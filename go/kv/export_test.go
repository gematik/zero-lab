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
	"slices"
	"time"
)

// KeepTopic copies what a memory store has of a topic; back puts the topic back to that.
func KeepTopic(s Store, topic string) (back func()) {
	m := s.(*memoryStore)
	m.mu.Lock()
	defer m.mu.Unlock()
	var kept *memTopic
	if t := m.topics[topic]; t != nil {
		kept = &memTopic{latest: t.latest, events: slices.Clone(t.events)}
	}
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if kept == nil {
			delete(m.topics, topic)
		} else {
			again := *kept
			m.topics[topic] = &again
		}
		m.wake()
	}
}

// PublishWithoutID publishes as a release of before the IDs does.
func PublishWithoutID(s Store, topic, payload string) {
	m := s.(*memoryStore)
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.topics[topic]
	if t == nil {
		t = &memTopic{}
		m.topics[topic] = t
	}
	t.latest = NewCursor(t.latest.number+1, EventID{})
	now := m.now()
	t.events = append(slices.Clone(t.events), memEvent{
		event: Event{Cursor: t.latest, Payload: []byte(payload), At: now}, expiresAt: now.Add(time.Minute),
	})
	m.wake()
}

// Links calls link for each event a memory store keeps of a topic.
func Links(s Store, topic string, link func(number uint64, id, previous EventID)) {
	m := s.(*memoryStore)
	m.mu.Lock()
	defer m.mu.Unlock()
	if t := m.topics[topic]; t != nil {
		for _, e := range t.events {
			link(e.event.Cursor.number, e.event.Cursor.id, e.previous)
		}
	}
}
