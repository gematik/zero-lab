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
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"
)

// EventID is a random name a publisher gives an event. The zero value is an ID that is not known: that of an
// event a release of before the IDs published.
type EventID [16]byte

// NewEventID returns the ID of a new event.
func NewEventID() EventID {
	var id EventID
	_, _ = rand.Read(id[:]) // never fails
	return id
}

// EventIDOf returns the ID a backend stored as bytes; what has not the length of one is not known.
func EventIDOf(b []byte) EventID {
	var id EventID
	if len(b) == len(id) {
		copy(id[:], b)
	}
	return id
}

// differs reports that two IDs are known and not the same.
func (id EventID) differs(other EventID) bool {
	return id != EventID{} && other != EventID{} && id != other
}

// Cursor is a place in a topic: the number of an event and its ID. Numbers of one topic count from 1 without
// a gap, in the order in which the events were committed; the zero value is the place before the first. The
// ID is what tells the event from another that got its number after the database went back. The fields are
// not exported, so that no follower starts from a number alone without knowing it.
type Cursor struct {
	number uint64
	id     EventID
}

// NewCursor is the cursor of the event with this number and ID, for the backends of this module. With the
// zero ID the place is followed by its number alone.
func NewCursor(number uint64, id EventID) Cursor { return Cursor{number: number, id: id} }

// Number is the number of the event, 0 before the first.
func (c Cursor) Number() uint64 { return c.number }

// ID is the ID of the event, zero when it is not known.
func (c Cursor) ID() EventID { return c.id }

var (
	// ErrCursor is a place a topic does not continue from. [ErrRewound] and [ErrLapsed] say why; the follower
	// does the same for both: it calls [Feed.Latest], reads its state anew from where it is kept, and follows
	// from that cursor. What it heard and no longer finds there it keeps: the database may have lost it.
	ErrCursor = errors.New("kv: the topic does not continue from this cursor")
	// ErrRewound is a database that went back: a failover lost writes, or a restore brought back an older
	// state. More than the feed is concerned: what was used up since may be good again.
	ErrRewound = fmt.Errorf("%w: the database went back, the event is not in its history", ErrCursor)
	// ErrLapsed is a cursor whose following events are all past their retention.
	ErrLapsed = fmt.Errorf("%w: the events after it are past their retention", ErrCursor)
)

// Stream is the events one follower gets ([Feed.Follow]).
type Stream interface {
	// Events is closed when the stream ends.
	Events() <-chan Event
	// Err says, once Events is closed, why: nil when the context ended it.
	Err() error
}

// stream is a [Stream] one goroutine fills.
type stream struct {
	events chan Event
	err    atomic.Pointer[error]
}

func (s *stream) Events() <-chan Event { return s.events }

func (s *stream) Err() error {
	if err := s.err.Load(); err != nil {
		return *err
	}
	return nil
}

// newStream runs fill, which sends events until deliver reports false or it has an error.
func newStream(ctx context.Context, fill func(deliver func(Event) bool) error) *stream {
	s := &stream{events: make(chan Event, 16)}
	go func() {
		defer close(s.events)
		err := fill(func(e Event) bool {
			select {
			case s.events <- e:
				return true
			case <-ctx.Done():
				return false
			}
		})
		if err != nil && ctx.Err() == nil {
			s.err.Store(&err)
		}
	}()
	return s
}

// Look is what a follower finds in a topic when it looks for the events after its cursor. A backend reads all
// of it in one statement, so from one snapshot: an event committed between two reads would look like one that
// is gone.
type Look struct {
	// Latest is the cursor of the last event published, zero for a topic that is not there. Its ID is zero
	// when a release of before the IDs published that event.
	Latest Cursor
	// Events are the first events after the cursor, in order, and Previous the ID the first of them names as
	// that of the event before it.
	Events   []Event
	Previous EventID
	// More reports that there may be further events, so that the follower looks again at once.
	More bool
}

// judge reports whether the topic continues from c. An ID that is not known decides nothing.
func (l Look) judge(c Cursor) error {
	switch {
	case l.Latest.number < c.number, l.Latest.number == c.number && l.Latest.id.differs(c.id):
		return ErrRewound
	case l.Latest.number == c.number:
		return nil
	case len(l.Events) == 0:
		return ErrLapsed
	case l.Events[0].Cursor.number == c.number+1 && l.Previous.differs(c.id):
		return ErrRewound
	}
	return nil
}

// FirstLookTimeout is how long [Feed.Follow] waits for the database's answer about its cursor.
const FirstLookTimeout = 10 * time.Second

// Follower is how a backend follows a topic; the judgement of what it finds is the same for all.
type Follower struct {
	// Look reads what there is after a cursor.
	Look func(ctx context.Context, after Cursor) (Look, error)
	// Wait returns when it is time to look again, or when ctx ends. What is published between a look and the
	// wait that follows it must end the wait or be found by the next look in time.
	Wait func(ctx context.Context)
	// Close, when set, is called at the end of the stream.
	Close func()
	// Timeout bounds the first look; zero is [FirstLookTimeout].
	Timeout time.Duration
}

// Follow implements [Feed.Follow]: it looks once before it returns, so that a cursor the topic does not
// continue from and a database that does not answer are errors of the call.
func (f Follower) Follow(ctx context.Context, topic string, from Cursor) (Stream, error) {
	if topic == "" || len(topic) > MaxTopicLen {
		return nil, ErrEvent
	}
	timeout := f.Timeout
	if timeout == 0 {
		timeout = FirstLookTimeout
	}
	first, cancel := context.WithTimeout(ctx, timeout)
	found, err := f.look(first, from)
	cancel()
	if err != nil {
		return nil, err
	}
	return newStream(ctx, func(deliver func(Event) bool) error {
		if f.Close != nil {
			defer f.Close()
		}
		cursor, warned := from, false
		for {
			for _, e := range found.Events {
				if !warned && cursor.id != (EventID{}) && e.Cursor.id == (EventID{}) {
					warned = true
					slog.WarnContext(ctx, "kv: an event without an ID, from a release of before the IDs: next to such events the follower may miss that the database went back", "topic", topic, "number", e.Cursor.number)
				}
				if !deliver(e) {
					return nil
				}
				cursor = e.Cursor
			}
			if !found.More {
				f.Wait(ctx)
			}
			if ctx.Err() != nil {
				return nil
			}
			if found, err = f.look(ctx, cursor); err != nil {
				if ctx.Err() == nil {
					logEnd(ctx, topic, cursor, err)
				}
				return err
			}
		}
	}), nil
}

func (f Follower) look(ctx context.Context, after Cursor) (Look, error) {
	found, err := f.Look(ctx, after)
	if err == nil {
		err = found.judge(after)
	}
	return found, err
}

func logEnd(ctx context.Context, topic string, cursor Cursor, err error) {
	at := []any{"topic", topic, "number", cursor.number}
	switch {
	case errors.Is(err, ErrRewound):
		slog.ErrorContext(ctx, "kv: the database went back: events a follower has seen are not in its history, and what was used up since may be good again", at...)
	case errors.Is(err, ErrLapsed):
		slog.WarnContext(ctx, "kv: a follower was slower than the retention of the events: they are gone", at...)
	default:
		slog.WarnContext(ctx, "kv: a follower ends", append(at, "error", err)...)
	}
}
