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

package httpguard

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeStore is the shared store of the replicas in a test: an insert if absent per key and share.
type fakeStore struct {
	mu    sync.Mutex
	taken map[string]map[int]bool
	calls int
	err   error
}

func (s *fakeStore) Take(_ context.Context, key string, from, shares int, _ time.Time) (int, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.err != nil {
		return 0, false, s.err
	}
	if s.taken == nil {
		s.taken = map[string]map[int]bool{}
	}
	if s.taken[key] == nil {
		s.taken[key] = map[int]bool{}
	}
	for share := from; share < shares; share++ {
		if !s.taken[key][share] {
			s.taken[key][share] = true
			return share, true, nil
		}
	}
	return 0, false, nil
}

// clock is a time the test sets.
type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.at }

func (c *clock) set(at time.Time) { c.mu.Lock(); defer c.mu.Unlock(); c.at = at }

var start = time.Unix(1_800_000_000, 0) // a multiple of a minute

func newLimiter(t testing.TB, name string, limit Limit, s LimitStore, c *clock) *Limiter {
	t.Helper()
	l, err := NewLimiter(name, limit, s, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestA_26668_03_EveryAnswerSaysWhereTheClientStands(t *testing.T) {
	c := &clock{at: start.Add(20*time.Second + 500*time.Millisecond)}
	l := newLimiter(t, "token", Limit{Requests: 3, Window: time.Minute}, &fakeStore{}, c)
	for _, want := range []string{"2", "1", "0"} {
		d := l.Allow(context.Background(), "192.0.2.1")
		h := http.Header{}
		d.SetHeaders(h)
		if !d.Allowed || h.Get("RateLimit-Policy") != `"token";q=3;w=60` ||
			h.Get("RateLimit") != `"token";r=`+want+`;t=40;a=`+want+`;w=40` || len(h) != 2 {
			t.Fatalf("request with %s left: %+v, headers %v", want, d, h)
		}
	}
}

func TestA_26668_03_EachLimitOfARequestHasItsItem(t *testing.T) {
	c := &clock{at: start.Add(500 * time.Millisecond)}
	h := http.Header{}
	for _, l := range []*Limiter{
		newLimiter(t, "address", Limit{Requests: 5, Window: time.Minute}, nil, c),
		newLimiter(t, "client", Limit{Requests: 2, Window: 1500 * time.Millisecond}, nil, c),
	} {
		l.Allow(context.Background(), "k").SetHeaders(h)
	}
	if got := h.Values("RateLimit-Policy"); !slices.Equal(got, []string{`"address";q=5;w=60`, `"client";q=2;w=2`}) {
		t.Errorf("RateLimit-Policy %q", got)
	}
	if got := h.Values("RateLimit"); !slices.Equal(got, []string{`"address";r=4;t=60;a=4;w=60`, `"client";r=1;t=2;a=1;w=2`}) {
		t.Errorf("RateLimit %q", got)
	}
}

func TestA_30510_A_30225_ARefusedClientIsToldWhenToComeBackAndTheFirstRefusalIsMarked(t *testing.T) {
	c := &clock{at: start.Add(20*time.Second + 500*time.Millisecond)}
	l := newLimiter(t, "token", Limit{Requests: 1, Window: time.Minute}, &fakeStore{}, c)
	if !l.Allow(context.Background(), "k").Allowed {
		t.Fatal("the first request is refused")
	}
	first, second := l.Allow(context.Background(), "k"), l.Allow(context.Background(), "k")
	h := http.Header{}
	first.SetHeaders(h)
	if first.Allowed || !first.FirstRefusal || second.FirstRefusal || first.RetryAfter != 39500*time.Millisecond ||
		h.Get("Retry-After") != "40" || h.Get("RateLimit") != `"token";r=0;t=40;a=0;w=40` {
		t.Fatalf("refusals: %+v, %+v, headers %v", first, second, h)
	}
	c.set(start.Add(time.Minute))
	if d := l.Allow(context.Background(), "k"); !d.Allowed || d.FirstRefusal {
		t.Fatalf("the next window: %+v", d)
	}
}

func TestServerRule3_ReplicasOnOneStoreNeverLetMoreThanTheLimitThrough(t *testing.T) {
	const limit = 50
	s, c := &fakeStore{}, &clock{at: start}
	replicas := make([]*Limiter, 4)
	for i := range replicas {
		replicas[i] = newLimiter(t, "token", Limit{Requests: limit, Window: time.Minute}, s, c)
	}
	var mu sync.Mutex
	var allowed, refused int
	var wg sync.WaitGroup
	for i := range 400 {
		wg.Go(func() {
			d := replicas[i%len(replicas)].Allow(context.Background(), "192.0.2.1")
			mu.Lock()
			defer mu.Unlock()
			if d.Allowed {
				allowed++
			} else {
				refused++
			}
		})
	}
	wg.Wait()
	// What a replica took and did not use is lost: at most a share less one per replica.
	if allowed > limit || allowed < limit-len(replicas)*(limit/10-1) {
		t.Fatalf("%d of 400 requests let through for a limit of %d", allowed, limit)
	}
	if s.calls > limit/(limit/10)+len(replicas) {
		t.Fatalf("%d round trips to the store for %d requests", s.calls, allowed+refused)
	}
}

func TestServerRule3_AReplicaAloneLetsTheWholeLimitThrough(t *testing.T) {
	for _, requests := range []int{1, 7, 10, 95, 100} {
		l := newLimiter(t, "token", Limit{Requests: requests, Window: time.Minute}, &fakeStore{}, &clock{at: start})
		allowed := 0
		for range requests * 2 {
			if l.Allow(context.Background(), "k").Allowed {
				allowed++
			}
		}
		if allowed != requests {
			t.Errorf("limit %d: %d let through", requests, allowed)
		}
	}
}

func TestServerRule3_WithoutTheStoreAReplicaCountsForItselfAndSaysSo(t *testing.T) {
	down := errors.New("store down")
	c := &clock{at: start}
	l := newLimiter(t, "token", Limit{Requests: 20, Window: time.Minute}, &fakeStore{err: down}, c)
	allowed := 0
	for range 40 {
		d := l.Allow(context.Background(), "k")
		if d.Allowed {
			allowed++
		}
		if d.Allowed && allowed%2 == 1 && !errors.Is(d.StoreErr, down) {
			t.Fatalf("request %d took a share without the store and does not say so: %+v", allowed, d)
		}
	}
	if allowed != 20 {
		t.Fatalf("%d let through for a limit of 20", allowed)
	}
	alone := newLimiter(t, "token", Limit{Requests: 20, Window: time.Minute}, nil, c)
	if d := alone.Allow(context.Background(), "k"); !d.Allowed || d.StoreErr != nil {
		t.Fatalf("a limiter with no store: %+v", d)
	}
}

func TestServerRule2_ARequestOverTheLimitDoesNotAskTheStore(t *testing.T) {
	s := &fakeStore{}
	l := newLimiter(t, "token", Limit{Requests: 100, Window: time.Minute}, s, &clock{at: start})
	for range 1000 {
		l.Allow(context.Background(), "k")
	}
	if s.calls != 10 {
		t.Fatalf("%d round trips for 100 requests within the limit and 900 over it, want one per share", s.calls)
	}
}

func TestA_30224_LimitsByAddressAndByIdentityCountApart(t *testing.T) {
	s, c := &fakeStore{}, &clock{at: start}
	limit := Limit{Requests: 1, Window: time.Minute}
	byAddress := newLimiter(t, "token", limit, s, c)
	byClient := newLimiter(t, "token-client", limit, s, c)
	for _, key := range []string{"192.0.2.1", "2001:db8::1", "client-a"} {
		if !byAddress.Allow(context.Background(), key).Allowed || !byClient.Allow(context.Background(), key).Allowed {
			t.Fatalf("%s is limited by another key or limiter", key)
		}
	}
	if byAddress.Allow(context.Background(), "192.0.2.1").Allowed {
		t.Fatal("a key is let through twice")
	}
}

func TestTheKeysALimiterRemembersAreBounded(t *testing.T) {
	c := &clock{at: start}
	l := newLimiter(t, "token", Limit{Requests: 1, Window: time.Minute}, nil, c)
	for i := range maxKeys {
		l.Allow(context.Background(), strconv.Itoa(i))
	}
	c.set(start.Add(time.Minute))
	l.Allow(context.Background(), "new")
	if len(l.leases) != 1 {
		t.Fatalf("%d keys remembered once the windows of the others are over", len(l.leases))
	}
	for i := range maxKeys + 10 {
		l.Allow(context.Background(), strconv.Itoa(i))
	}
	if len(l.leases) > maxKeys {
		t.Fatalf("%d keys remembered within one window", len(l.leases))
	}
}

func TestAStoreThatAnswersOutOfRangeLetsNothingThrough(t *testing.T) {
	l := newLimiter(t, "token", Limit{Requests: 10, Window: time.Minute}, takeFunc(func() (int, bool, error) { return 99, true, nil }), &clock{at: start})
	if l.Allow(context.Background(), "k").Allowed {
		t.Fatal("a share the limit does not have is let through")
	}
}

type takeFunc func() (int, bool, error)

func (f takeFunc) Take(context.Context, string, int, int, time.Time) (int, bool, error) { return f() }

func TestParseLimit(t *testing.T) {
	if l, err := ParseLimit("120/1m"); err != nil || l != (Limit{Requests: 120, Window: time.Minute}) {
		t.Fatalf("120/1m: %+v, %v", l, err)
	}
	for _, s := range []string{"", "120", "0/1m", "-1/1m", "10/500ms", "10/", "/1m", "x/1m", "10/1x", "10/1m/1"} {
		if _, err := ParseLimit(s); !errors.Is(err, ErrLimit) {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestNewRefusesWhatCannotCount(t *testing.T) {
	limit := Limit{Requests: 1, Window: time.Second}
	now := func() time.Time { return start }
	for _, tc := range []struct {
		name  string
		limit Limit
		now   func() time.Time
	}{{"", limit, now}, {"a:b", limit, now}, {`a"b`, limit, now}, {"a\r\nb", limit, now}, {"ä", limit, now}, {"token", Limit{}, now}, {"token", limit, nil}} {
		if _, err := NewLimiter(tc.name, tc.limit, nil, tc.now); !errors.Is(err, ErrLimit) {
			t.Errorf("%q %+v: %v", tc.name, tc.limit, err)
		}
	}
}

func FuzzParseLimit(f *testing.F) {
	for _, s := range []string{"120/1m", "1/1s", "0/1m", "10/1h30m", "9999999999999999999/1m"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		l, err := ParseLimit(s)
		if err == nil && (l.Requests < 1 || l.Window < time.Second || !strings.Contains(s, "/")) {
			t.Fatalf("%q read as %+v", s, l)
		}
	})
}

// FuzzLimiter drives two replicas on one store with keys and times from the input: no key is let through more
// than the limit in a window, and every decision is within the window.
func FuzzLimiter(f *testing.F) {
	f.Add(uint8(7), []byte{0, 1, 2, 3, 0, 200, 1, 255, 0, 0})
	f.Fuzz(func(t *testing.T, requests uint8, steps []byte) {
		limit := Limit{Requests: int(requests%40) + 1, Window: 10 * time.Second}
		s, c := &fakeStore{}, &clock{at: start}
		replicas := []*Limiter{newLimiter(t, "f", limit, s, c), newLimiter(t, "f", limit, s, c)}
		allowed := map[string]int{}
		at := start
		for i, step := range steps {
			at = at.Add(time.Duration(step>>4) * 700 * time.Millisecond)
			c.set(at)
			key := string(rune('a' + step%4))
			d := replicas[i%2].Allow(context.Background(), key)
			window := at.Truncate(limit.Window)
			if !d.Reset.Equal(window.Add(limit.Window)) || d.ResetAfter != d.Reset.Sub(at) || d.Remaining < 0 || d.Remaining > limit.Requests ||
				d.RetryAfter < 0 || d.RetryAfter > limit.Window || d.Allowed != (d.RetryAfter == 0) {
				t.Fatalf("step %d: %+v", i, d)
			}
			if d.Allowed {
				counted := key + window.String()
				allowed[counted]++
				if allowed[counted] > limit.Requests {
					t.Fatalf("step %d: %s let through %d times for a limit of %d", i, key, allowed[counted], limit.Requests)
				}
			}
		}
	})
}
