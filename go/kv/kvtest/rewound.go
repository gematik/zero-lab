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

package kvtest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gematik/zero-lab/go/kv"
)

// Link is an event as the database keeps it: its number, its ID and that of the event before it.
type Link struct {
	Number       uint64
	ID, Previous kv.EventID
}

// History is a database whose feed a test can put back to an earlier state.
type History struct {
	// Open opens the store, which is a kv.Feed and kv.Transactor and whose followers look often.
	Open func(t *testing.T) kv.Store
	// Keep copies what the database has of topic; back puts the topic back to that, as a restore does.
	Keep func(t *testing.T, topic string) (back func())
	// PublishBefore publishes an event as the release before the IDs did.
	PublishBefore func(t *testing.T, topic, payload string)
	// Chain reads the topic's events in the order of their numbers.
	Chain func(t *testing.T, topic string) []Link
}

// Rewound runs what a follower is told when the database went back or the events are gone (server rule 13):
// a failover that lost writes and a restore both leave a topic whose numbers are given again.
func Rewound(t *testing.T, h History) {
	t.Helper()
	ctx := context.Background()
	// Plain and sealed alike: the errors of the feed below come through the sealed one.
	kinds := map[string]func(t *testing.T, raw kv.Store) kv.Feed{
		"plain": func(_ *testing.T, raw kv.Store) kv.Feed { return raw.(kv.Feed) },
		"sealed feed": func(t *testing.T, raw kv.Store) kv.Feed {
			return kv.NewSealedFeed(raw.(kv.Feed), ring(t, "a"), "kvtest events")
		},
		"sealed store": func(t *testing.T, raw kv.Store) kv.Feed {
			return kv.NewSealed(raw, ring(t, "a"), "kvtest records").(kv.Feed)
		},
	}
	run := func(name string, test func(t *testing.T, f kv.Feed)) {
		t.Helper()
		for _, kind := range slices.Sorted(maps.Keys(kinds)) {
			t.Run(name+", "+kind, func(t *testing.T) {
				s := h.Open(t)
				t.Cleanup(func() { _ = s.Close() })
				test(t, kinds[kind](t, s))
			})
		}
	}
	publish := func(t *testing.T, f kv.Feed, topic, history string, n int, retention time.Duration) (last kv.Cursor) {
		t.Helper()
		for range n {
			var err error
			if last, err = f.Publish(ctx, topic, []byte(history), retention); err != nil {
				t.Fatal(err)
			}
		}
		return last
	}
	// refused: the topic does not continue from the cursor, and Follow itself says so.
	refused := func(t *testing.T, f kv.Feed, topic string, from kv.Cursor, want error) {
		t.Helper()
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		if _, err := f.Follow(ctx, topic, from); !errors.Is(err, want) || !errors.Is(err, kv.ErrCursor) {
			t.Errorf("following from event %d: %v, want %v", from.Number(), err, want)
		}
	}
	// ends: the stream ends with the error, and no event comes before that.
	ends := func(t *testing.T, s kv.Stream, want error) {
		t.Helper()
		select {
		case e, ok := <-s.Events():
			if ok {
				t.Fatalf("event %d, %q, came and not the end of the stream", e.Cursor.Number(), e.Payload)
			}
		case <-time.After(wait):
			t.Fatal("the stream did not end")
		}
		if err := s.Err(); !errors.Is(err, want) || !errors.Is(err, kv.ErrCursor) {
			t.Fatalf("the stream ended with %v, want %v", err, want)
		}
	}
	// setup: five events, kept as of the third, and a follower that has seen them all.
	setup := func(t *testing.T, f kv.Feed, name string) (a string, back func(), third, fifth kv.Cursor, following *follower) {
		t.Helper()
		a = topic(name)
		third = publish(t, f, a, "A", 3, time.Minute)
		back = h.Keep(t, a)
		fifth = publish(t, f, a, "A", 2, time.Minute)
		following = follow(t, f, a, kv.Cursor{})
		for range 5 {
			following.next(t)
		}
		if following.cursor != fifth {
			t.Fatalf("the follower is at %v, the publisher was told %v", following.cursor, fifth)
		}
		return a, back, third, fifth, following
	}

	run("a database that went back is told to who follows, also when the new numbers have passed the cursor", func(t *testing.T, f kv.Feed) {
		a, back, third, fifth, following := setup(t, f, "overtaken")
		back()
		ends(t, following.events, kv.ErrRewound)
		for number := 4; number <= 7; number++ {
			if last := publish(t, f, a, "B", 1, time.Minute); last.Number() != uint64(number) {
				t.Fatalf("event %d of the new history has the number %d", number, last.Number())
			}
			refused(t, f, a, fifth, kv.ErrRewound)
		}
		// The place the database went back to has seen nothing that was lost.
		again := follow(t, f, a, third)
		for range 4 {
			if e := again.next(t); string(e.Payload) != "B" {
				t.Fatalf("event %d is %q", e.Cursor.Number(), e.Payload)
			}
		}
	})

	run("a running follower at a place the database did not lose goes on", func(t *testing.T, f kv.Feed) {
		a := topic("undisturbed")
		publish(t, f, a, "A", 3, time.Minute)
		back := h.Keep(t, a)
		following := follow(t, f, a, kv.Cursor{})
		for range 3 {
			following.next(t)
		}
		back()
		none(t, following.events)
		publish(t, f, a, "B", 2, time.Minute)
		for range 2 {
			following.next(t)
		}
	})

	run("a database that went back to before the topic was there", func(t *testing.T, f kv.Feed) {
		a := topic("gone")
		back := h.Keep(t, a)
		fifth := publish(t, f, a, "A", 5, time.Minute)
		following := follow(t, f, a, fifth)
		back()
		ends(t, following.events, kv.ErrRewound)
		refused(t, f, a, fifth, kv.ErrRewound)
		none(t, follow(t, f, a, kv.Cursor{}).events)
	})

	run("events past their retention are told apart from a database that went back", func(t *testing.T, f kv.Feed) {
		a := topic("lapsed")
		first := publish(t, f, a, "kept", 1, expiry)
		last := publish(t, f, a, "kept", 2, expiry)
		time.Sleep(settle)
		for _, from := range []kv.Cursor{{}, first} {
			refused(t, f, a, from, kv.ErrLapsed)
		}
		// Who has seen them all has lost nothing.
		at := follow(t, f, a, last)
		none(t, at.events)
		publish(t, f, a, "next", 1, time.Minute)
		at.next(t)
	})

	run("a cursor without an ID is followed by its number, and one beyond the last event is refused", func(t *testing.T, f kv.Feed) {
		a, back, _, _, _ := setup(t, f, "numbers")
		byNumber := kv.NewCursor(5, kv.EventID{})
		refused(t, f, a, kv.NewCursor(6, kv.EventID{}), kv.ErrRewound)
		refused(t, f, a, kv.NewCursor(1<<63, kv.EventID{}), kv.ErrRewound)
		none(t, follow(t, f, a, byNumber).events)
		back()
		refused(t, f, a, byNumber, kv.ErrRewound)
		publish(t, f, a, "B", 3, time.Minute)
		// The limit of a number alone: the new numbers have passed it, and nothing shows.
		follow(t, f, a, byNumber).next(t)
	})

	run("publishers of the release before the IDs beside those of this one make no false report", func(t *testing.T, f kv.Feed) {
		raw := h.Open(t)
		t.Cleanup(func() { _ = raw.Close() })
		a := topic("mixed")
		following := follow(t, raw.(kv.Feed), a, kv.Cursor{})
		for i, before := range []bool{true, false, false, true, true, false, true, false, false} {
			if before {
				h.PublishBefore(t, a, "before")
			} else {
				publish(t, f, a, "now", 1, time.Minute)
			}
			latest, err := f.Latest(ctx, a)
			if err != nil || latest.Number() != uint64(i+1) || (latest.ID() == kv.EventID{}) != before {
				t.Fatalf("event %d, of the release before: %v: latest %v, err %v", i+1, before, latest, err)
			}
			if e := following.next(t); e.Cursor != latest {
				t.Fatalf("event %d came as %v, latest is %v", i+1, e.Cursor, latest)
			}
			// Another starts from each place there is.
			none(t, follow(t, raw.(kv.Feed), a, latest).events)
		}
	})

	run("the limit: beside an event without an ID a database that went back shows by the numbers alone", func(t *testing.T, f kv.Feed) {
		a, back, _, fifth, following := setup(t, f, "limit")
		following.stop()
		back()
		h.PublishBefore(t, a, "B")
		refused(t, f, a, fifth, kv.ErrRewound)
		h.PublishBefore(t, a, "B")
		last := publish(t, f, a, "B", 1, time.Minute)
		if e := follow(t, f, a, fifth).next(t); e.Cursor != last {
			t.Fatalf("event %v came, want %v", e.Cursor, last)
		}
	})

	run("the events of many publishers and of transactions form one chain", func(t *testing.T, f kv.Feed) {
		a := topic("chain")
		tx, ok := f.(kv.Transactor)
		var wg sync.WaitGroup
		errs := make(chan error, concurrent*5)
		for range concurrent {
			wg.Go(func() {
				for range 5 {
					if !ok {
						_, err := f.Publish(ctx, a, []byte("e"), time.Minute)
						errs <- err
						continue
					}
					errs <- tx.Tx(ctx, func(tx kv.Tx) error {
						if err := tx.Publish(ctx, a, []byte("e"), time.Minute); err != nil {
							return err
						}
						return tx.Publish(ctx, a, []byte("e"), time.Minute)
					})
					failed := errors.New("failed")
					if err := tx.Tx(ctx, func(tx kv.Tx) error { return errors.Join(tx.Publish(ctx, a, []byte("e"), time.Minute), failed) }); !errors.Is(err, failed) {
						t.Errorf("a transaction that fails: %v", err)
					}
				}
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		want := concurrent * 5
		if ok {
			want *= 2
		}
		chain := h.Chain(t, a)
		if len(chain) != want {
			t.Fatalf("%d events, want %d", len(chain), want)
		}
		var previous kv.EventID
		for i, link := range chain {
			if link.Number != uint64(i+1) || link.ID == (kv.EventID{}) || link.Previous != previous {
				t.Fatalf("event %d: %+v, the one before it is %x", i+1, link, previous)
			}
			previous = link.ID
		}
	})

	run("an event committed while a follower looks makes no false report", func(t *testing.T, f kv.Feed) {
		a := topic("race")
		publishing, stop := context.WithCancel(ctx)
		var wg sync.WaitGroup
		defer wg.Wait()
		defer stop()
		for range 2 {
			wg.Go(func() {
				for publishing.Err() == nil {
					if _, err := f.Publish(ctx, a, []byte("e"), time.Minute); err != nil {
						t.Errorf("publish: %v", err)
						return
					}
				}
			})
		}
		following := follow(t, f, a, kv.Cursor{})
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); {
			latest, err := f.Latest(ctx, a)
			if err != nil {
				t.Fatal(err)
			}
			looking, cancel := context.WithCancel(ctx)
			if _, err := f.Follow(looking, a, latest); err != nil {
				t.Errorf("following from the last event, %d: %v", latest.Number(), err)
			}
			cancel()
			following.next(t)
		}
	})

	// What the guide for hosts has a mirror of revocations do, step by step.
	run("a revocation a follower heard and the database lost stays in force with it", func(t *testing.T, f kv.Feed) {
		a := topic("mirror")
		revoke := func(sid string, retention time.Duration) {
			t.Helper()
			if _, err := f.Publish(ctx, a, []byte(sid), retention); err != nil {
				t.Fatal(err)
			}
		}
		revoked, heard := map[string]bool{}, kv.Cursor{}
		hear := func(s kv.Stream, n int) {
			t.Helper()
			for range n {
				e := next(t, s)
				revoked[string(e.Payload)], heard = true, e.Cursor
			}
		}
		// readAnew is what the host does on an ErrCursor and on a gap; records is what the database has.
		readAnew := func(records ...string) kv.Stream {
			t.Helper()
			latest, err := f.Latest(ctx, a)
			if err != nil {
				t.Fatal(err)
			}
			for _, sid := range records {
				revoked[sid] = true
			}
			return follow(t, f, a, latest).events
		}
		revoke("kept", time.Minute)
		back := h.Keep(t, a)
		s := follow(t, f, a, kv.Cursor{}).events
		revoke("lost", time.Minute)
		hear(s, 2)
		back()
		ends(t, s, kv.ErrRewound)
		s = readAnew("kept")
		revoke("new", time.Minute)
		hear(s, 1)
		// The same when the new events are past their retention: the break is hidden behind a gap.
		back()
		ends(t, s, kv.ErrRewound)
		revoke("unheard", expiry)
		revoke("unheard", expiry)
		time.Sleep(settle)
		revoke("after the gap", time.Minute)
		before := heard
		s = follow(t, f, a, heard).events
		hear(s, 1)
		if heard.Number() == before.Number()+1 {
			t.Fatal("no gap shows")
		}
		readAnew("kept", "unheard")
		for _, sid := range []string{"kept", "lost", "new", "unheard", "after the gap"} {
			if !revoked[sid] {
				t.Errorf("%s is no longer revoked: %v", sid, fmt.Sprint(revoked))
			}
		}
	})
}
