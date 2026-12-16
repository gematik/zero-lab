// Copyright (Change Date see Readme), gematik GmbH
//
// Licensed under the EUPL, Version 1.2 or - as soon they will be approved by the
// European Commission – subsequent versions of the EUPL (the "Licence").
// You may not use this work except in compliance with the Licence.
//
// You find a copy of the Licence in the "Licence" file or at
// https://joinup.ec.europa.eu/collection/eupl/eupl-text-eupl-12
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the Licence is distributed on an "AS IS" basis,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either expressed or implied.
// In case of changes by gematik find details in the "Readme" file.
//
// See the Licence for the specific language governing permissions and limitations under the Licence.
//
// *******
//
// For additional notes and disclaimer from gematik and in case of changes by gematik,
// find details in the "Readme" file.

package kv

import (
	"context"
	"time"
)

// memTopic is a topic of the memory store: its counter, which never goes back, and the events kept.
type memTopic struct {
	latest Cursor
	events []memEvent
}

type memEvent struct {
	event Event
	// previous is the ID of the event before this one.
	previous  EventID
	expiresAt time.Time
}

// memTx is a transaction of the memory store. The store's lock is held while fn runs, so nothing else
// reads or writes; what fn changed is undone from before and topics when it fails.
type memTx struct {
	s   *memoryStore
	ops TxOps
	// before holds, for each key the transaction wrote, the record of before it (nil: none).
	before map[string]*memEntry
	// topics holds, for each topic it published to, the counter and the events of before.
	topics    map[string]memTopic
	published bool
}

// Tx implements [Transactor]. The store is locked while fn runs: a call of the store itself inside fn
// waits for the transaction that makes it, which is forever.
func (s *memoryStore) Tx(_ context.Context, fn func(tx Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	tx := &memTx{s: s, before: map[string]*memEntry{}, topics: map[string]memTopic{}}
	if err := fn(tx); err != nil {
		tx.undo()
		return err
	}
	if tx.published {
		s.wake()
	}
	return nil
}

func (tx *memTx) undo() {
	for key, entry := range tx.before {
		if entry == nil {
			delete(tx.s.items, key)
		} else {
			tx.s.items[key] = *entry
		}
	}
	for name, was := range tx.topics {
		if was.latest == (Cursor{}) {
			delete(tx.s.topics, name)
			continue
		}
		topic := tx.s.topics[name]
		*topic = was
	}
}

// remember keeps the record of before the first write of key.
func (tx *memTx) remember(key string) {
	if _, kept := tx.before[key]; kept {
		return
	}
	if entry, ok := tx.s.items[key]; ok {
		tx.before[key] = &entry
	} else {
		tx.before[key] = nil
	}
}

func (tx *memTx) live(key string) (memEntry, bool) {
	entry, ok := tx.s.items[key]
	if !ok || entry.expired(tx.s.now()) {
		return memEntry{}, false
	}
	return entry, true
}

func (tx *memTx) Get(_ context.Context, key string) ([]byte, bool, error) {
	if err := tx.ops.Count(); err != nil {
		return nil, false, err
	}
	entry, ok := tx.live(key)
	return clone(entry.value), ok, nil
}

func (tx *memTx) Set(_ context.Context, key string, value []byte, ttl time.Duration) error {
	if err := tx.ops.Count(); err != nil {
		return err
	}
	tx.remember(key)
	tx.s.items[key] = memEntry{value: clone(value), expiresAt: tx.s.ttlExpiry(ttl)}
	return nil
}

func (tx *memTx) SetIfAbsent(_ context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	if err := tx.ops.Count(); err != nil {
		return false, err
	}
	if _, ok := tx.live(key); ok {
		return false, nil
	}
	tx.remember(key)
	tx.s.items[key] = memEntry{value: clone(value), expiresAt: tx.s.ttlExpiry(ttl)}
	return true, nil
}

func (tx *memTx) Take(_ context.Context, key string) ([]byte, bool, error) {
	if err := tx.ops.Count(); err != nil {
		return nil, false, err
	}
	entry, ok := tx.live(key)
	tx.remember(key)
	delete(tx.s.items, key)
	return clone(entry.value), ok, nil
}

func (tx *memTx) Delete(_ context.Context, key string) error {
	if err := tx.ops.Count(); err != nil {
		return err
	}
	tx.remember(key)
	delete(tx.s.items, key)
	return nil
}

func (tx *memTx) Publish(ctx context.Context, topic string, event []byte, retention time.Duration) error {
	return tx.PublishNumbered(ctx, topic, retention, func(Cursor) ([]byte, error) { return event, nil })
}

// PublishNumbered implements [NumberedTx].
func (tx *memTx) PublishNumbered(_ context.Context, topic string, retention time.Duration, event func(Cursor) ([]byte, error)) error {
	if err := tx.ops.Count(); err != nil {
		return err
	}
	if tx.s.ephemeral {
		return ErrEphemeralEvent
	}
	if err := CheckEvent(topic, nil, retention); err != nil {
		return err
	}
	if _, kept := tx.topics[topic]; !kept {
		was := memTopic{}
		if t := tx.s.topics[topic]; t != nil {
			// publish makes a new slice of events, so this one stays as it is.
			was = *t
		}
		tx.topics[topic] = was
	}
	// The topic is remembered before the event is made: an event that fails leaves the counter raised,
	// which the failed transaction undoes.
	tx.published = true
	_, err := tx.s.publish(topic, retention, event)
	return err
}

// publish appends the event that event makes for its number; the store's lock is held. When event fails
// or makes an event the feed does not take, nothing is appended and the counter stays.
func (s *memoryStore) publish(topic string, retention time.Duration, event func(Cursor) ([]byte, error)) (Cursor, error) {
	t := s.topics[topic]
	if t == nil {
		t = &memTopic{}
		s.topics[topic] = t
	}
	now := s.now()
	// Events whose time is over go when the next one comes.
	kept := t.events[:0:0]
	for _, e := range t.events {
		if e.expiresAt.After(now) {
			kept = append(kept, e)
		}
	}
	cursor := NewCursor(t.latest.number+1, NewEventID())
	payload, err := event(cursor)
	if err == nil {
		err = CheckEvent(topic, payload, retention)
	}
	if err != nil {
		if t.latest == (Cursor{}) {
			delete(s.topics, topic)
		}
		return Cursor{}, err
	}
	kept = append(kept, memEvent{
		event:     Event{Cursor: cursor, Payload: clone(payload), At: now},
		previous:  t.latest.id,
		expiresAt: now.Add(retention),
	})
	t.latest, t.events = cursor, kept
	return cursor, nil
}

// wake lets every follower look again; the store's lock is held.
func (s *memoryStore) wake() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// Publish implements [Feed].
func (s *memoryStore) Publish(ctx context.Context, topic string, event []byte, retention time.Duration) (Cursor, error) {
	return s.PublishNumbered(ctx, topic, retention, func(Cursor) ([]byte, error) { return event, nil })
}

// PublishNumbered implements [NumberedFeed].
func (s *memoryStore) PublishNumbered(_ context.Context, topic string, retention time.Duration, event func(Cursor) ([]byte, error)) (Cursor, error) {
	if s.ephemeral {
		return Cursor{}, ErrEphemeralEvent
	}
	if err := CheckEvent(topic, nil, retention); err != nil {
		return Cursor{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Cursor{}, ErrClosed
	}
	cursor, err := s.publish(topic, retention, event)
	if err != nil {
		return Cursor{}, err
	}
	s.wake()
	return cursor, nil
}

// Latest implements [Feed].
func (s *memoryStore) Latest(_ context.Context, topic string) (Cursor, error) {
	if s.ephemeral {
		return Cursor{}, ErrEphemeralEvent
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Cursor{}, ErrClosed
	}
	if t := s.topics[topic]; t != nil {
		return t.latest, nil
	}
	return Cursor{}, nil
}

// Follow implements [Feed].
func (s *memoryStore) Follow(ctx context.Context, topic string, from Cursor) (Stream, error) {
	if s.ephemeral {
		return nil, ErrEphemeralEvent
	}
	// changed is of the last look, which the wait after it needs: what is published in between has closed it.
	var changed chan struct{}
	return Follower{
		Look: func(_ context.Context, after Cursor) (Look, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.closed {
				return Look{}, ErrClosed
			}
			changed = s.changed
			t := s.topics[topic]
			if t == nil {
				return Look{}, nil
			}
			found, now := Look{Latest: t.latest}, s.now()
			for _, e := range t.events {
				if e.event.Cursor.number <= after.number || !e.expiresAt.After(now) {
					continue
				}
				if len(found.Events) == 0 {
					found.Previous = e.previous
				}
				found.Events = append(found.Events, Event{Cursor: e.event.Cursor, Payload: clone(e.event.Payload), At: e.event.At})
			}
			return found, nil
		},
		Wait: func(ctx context.Context) {
			select {
			case <-changed:
			case <-ctx.Done():
			}
		},
	}.Follow(ctx, topic, from)
}
