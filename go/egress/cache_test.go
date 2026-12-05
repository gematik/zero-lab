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

package egress

import (
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"
)

// TLSV-050: the cache holds at most its size; an insert first drops the verdicts no longer reusable, then
// the one that would end soonest, and a verdict is not served at or after its end.
func TestTLSV050TheVerdictCacheIsBounded(t *testing.T) {
	cache := newVerdictCache(3)
	key := func(i int) verdictKey { return keyFor(strconv.Itoa(i), nil) }
	valid := func(until time.Time) Verdict { return Verdict{Code: Valid, ReusableUntil: until} }

	cache.keep(key(1), valid(at.Add(time.Minute)), at)
	cache.keep(key(2), valid(at.Add(3*time.Hour)), at)
	cache.keep(key(3), valid(at.Add(2*time.Hour)), at)
	cache.keep(key(4), valid(at.Add(4*time.Hour)), at)
	if len(cache.entries) != 3 {
		t.Fatalf("%d entries", len(cache.entries))
	}
	if _, ok := cache.reusable(key(1), at); ok {
		t.Fatal("the soonest-ending verdict survived a full insert")
	}
	for _, i := range []int{2, 3, 4} {
		if _, ok := cache.reusable(key(i), at); !ok {
			t.Fatalf("verdict %d was dropped", i)
		}
	}

	later := at.Add(150 * time.Minute)
	cache.keep(key(5), valid(later.Add(time.Hour)), later)
	if _, ok := cache.reusable(key(3), later); ok {
		t.Fatal("an ended verdict is served")
	}
	if _, ok := cache.reusable(key(2), later); !ok {
		t.Fatal("a live verdict was evicted while an ended one could go")
	}
	if reused, ok := cache.reusable(key(4), at.Add(4*time.Hour)); ok {
		t.Fatalf("served at its end, until %s", reused.ReusableUntil)
	}

	cache.keep(key(6), Verdict{Code: NameMismatch, ReusableUntil: at.Add(time.Hour)}, at)
	cache.keep(key(7), valid(at), at)
	for _, i := range []int{6, 7} {
		if _, ok := cache.reusable(key(i), at); ok {
			t.Fatalf("verdict %d is a refusal or ended, and was kept", i)
		}
	}
}

// TLSV-050: concurrent handshakes share the cache safely and it stays bounded (run with -race).
func TestTLSV050TheVerdictCacheIsSafeForConcurrentUse(t *testing.T) {
	cache := newVerdictCache(16)
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for i := range 200 {
				key := keyFor(fmt.Sprint(worker, i%40), nil)
				cache.keep(key, Verdict{Code: Valid, ReusableUntil: at.Add(time.Duration(i+1) * time.Minute)}, at)
				cache.reusable(key, at)
			}
		})
	}
	wg.Wait()
	if len(cache.entries) > 16 {
		t.Fatalf("%d entries", len(cache.entries))
	}
}

// TLSV-050: the key separates hosts and chains, and certificate boundaries; the host compares without case.
func TestTLSV050TheKeyNamesChainAndHost(t *testing.T) {
	base := keyFor("www.web.test", [][]byte{{1, 2}, {3}})
	for name, other := range map[string]verdictKey{
		"host":     keyFor("alt.web.test", [][]byte{{1, 2}, {3}}),
		"boundary": keyFor("www.web.test", [][]byte{{1}, {2, 3}}),
		"chain":    keyFor("www.web.test", [][]byte{{1, 2}}),
	} {
		if other == base {
			t.Errorf("another %s, the same key", name)
		}
	}
	if keyFor("WWW.web.TEST", [][]byte{{1, 2}, {3}}) != base {
		t.Error("the host's case changes the key")
	}
}
