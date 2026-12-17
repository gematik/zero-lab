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
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrLimit is returned for a limit or a limiter that cannot count.
var ErrLimit = errors.New("httpguard: invalid limit")

// Limit is how many requests a key may make within a window.
type Limit struct {
	Requests int
	Window   time.Duration
}

// ParseLimit reads a limit as a configuration writes it: "120/1m". The window is a second or more.
func ParseLimit(s string) (Limit, error) {
	count, window, _ := strings.Cut(s, "/")
	requests, errCount := strconv.Atoi(count)
	duration, errWindow := time.ParseDuration(window)
	limit := Limit{Requests: requests, Window: duration}
	if errCount != nil || errWindow != nil || !limit.valid() {
		return Limit{}, fmt.Errorf("%w: %q is not <requests>/<window of a second or more>", ErrLimit, s)
	}
	return limit, nil
}

func (l Limit) valid() bool { return l.Requests >= 1 && l.Window >= time.Second }

// LimitStore is what the replicas share. Take writes the first share of key from from on, below shares, that no
// replica has taken yet, and keeps it until until; it reports false when all are taken. Taking must be
// atomic across replicas, an insert if absent. The key carries the window, so records of past windows are
// never read again.
type LimitStore interface {
	Take(ctx context.Context, key string, from, shares int, until time.Time) (share int, ok bool, err error)
}

// LimitDecision is the answer to one request.
type LimitDecision struct {
	Allowed bool
	// Name and Window are the limiter's: what the client is told its limit is called, and for how long it counts.
	Name   string
	Window time.Duration
	// Limit and Remaining are what the answering replica knows; Remaining can be higher than what the
	// others have left.
	Limit, Remaining int
	// Reset is when the window ends and ResetAfter how long that is from the request; RetryAfter is how long
	// a refused client waits, zero when allowed.
	Reset                  time.Time
	ResetAfter, RetryAfter time.Duration
	// FirstRefusal marks this replica's first refusal of the key in the window, so that reaching a limit
	// is reported as a security event once per window and not once per request (A_30225).
	FirstRefusal bool
	// StoreErr is why this replica counted for itself alone: the store did not answer. Nil with a store
	// that did, and with no store at all.
	StoreErr error
}

// SetHeaders tells the client where it stands in RateLimit and RateLimit-Policy (gemSpec_ZETA 2.0.0_CC2
// A_26668-03) and, when refused, when to come back (A_30510, RFC 6585 4, RFC 9110 10.2.3). Both fields are
// lists: a request that several limits count calls it for each decision, and each adds its own item. The body
// of a 429 is the caller's.
func (d LimitDecision) SetHeaders(h http.Header) {
	// A window of a fraction of a second more is told as the longer one, which promises no more than the limit.
	window := int64((d.Window + time.Second - 1) / time.Second)
	remaining, reset := strconv.Itoa(d.Remaining), seconds(d.ResetAfter)
	h.Add("RateLimit-Policy", `"`+d.Name+`";q=`+strconv.Itoa(d.Limit)+";w="+strconv.FormatInt(window, 10))
	// A_26668-03 names draft-ietf-httpapi-ratelimit-headers without a version. Up to -11 the parameters are r
	// and t, from -12 on a and w; a recipient of either ignores those it does not know.
	h.Add("RateLimit", `"`+d.Name+`";r=`+remaining+";t="+reset+";a="+remaining+";w="+reset)
	if !d.Allowed {
		h.Set("Retry-After", seconds(d.RetryAfter))
	}
}

// seconds is the first whole number of seconds after d, so that a client that waits for it is not early.
func seconds(d time.Duration) string { return strconv.FormatInt(int64(d/time.Second)+1, 10) }

// maxKeys bounds the keys a limiter remembers: beyond it the windows that are over are dropped, and if none
// is, it starts anew rather than grow with the keys an attacker can make up. What it forgets is only its
// lease: the count is in the store.
const maxKeys = 100_000

// Limiter counts the requests of a client in fixed windows, all replicas of a server together,
// without a round trip to their shared store for every request (server rules 2 and 3, gemSpec_ZETA
// A_26668-03). It is safe for concurrent use.
//
// The quota of a window is cut into shares, a tenth of the limit each. A replica takes the next free share
// from the store and lets that many requests through from memory; with no share left it refuses until the
// window ends, without asking again. A request within the limit so costs a tenth of a round trip and one over
// it none, which keeps the limiter from being turned against the store. What a replica took and did not use
// is lost to the client for that window; more than the limit never passes.
type Limiter struct {
	name          string
	limit         Limit
	store         LimitStore
	now           func() time.Time
	block, shares int

	mu     sync.Mutex
	leases map[string]*lease
}

// lease is what this replica holds of one key's quota in one window.
type lease struct {
	mu      sync.Mutex
	ends    time.Time
	left    int  // requests this replica may still let through without asking
	next    int  // the first share it has not seen taken
	total   int  // what it knows all replicas to have taken
	spent   bool // no share is left to ask for
	refused bool
}

// NewLimiter makes a limiter. The name separates its records in the store from those of other limiters, such as
// one per endpoint, and is what clients see the limit called in RateLimit: letters, digits, '-', '_' and '.'.
// A nil store counts for this replica alone.
func NewLimiter(name string, limit Limit, store LimitStore, now func() time.Time) (*Limiter, error) {
	if !validName(name) || !limit.valid() || now == nil {
		return nil, fmt.Errorf("%w: limiter %q, %d/%s", ErrLimit, name, limit.Requests, limit.Window)
	}
	block := max(limit.Requests/10, 1)
	return &Limiter{
		name: name, limit: limit, store: store, now: now,
		block: block, shares: (limit.Requests + block - 1) / block,
		leases: map[string]*lease{},
	}, nil
}

// validName keeps the name from breaking out of the store's key and of the header's quoted string.
func validName(name string) bool {
	for _, c := range []byte(name) {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return name != ""
}

// Allow counts one request of key: a client's address, or an identity such as a DPoP key's thumbprint or a
// client_id, which the Guard limits itself and leaves to no component in front (A_30224). The key is the
// caller's, and so is what it hides of it from the store.
func (l *Limiter) Allow(ctx context.Context, key string) LimitDecision {
	at := l.now()
	// Windows start where the clock is a multiple of their length, so all replicas have the same.
	starts := at.Truncate(l.limit.Window)
	ends := starts.Add(l.limit.Window)
	held := l.lease(key, at, ends)

	held.mu.Lock()
	defer held.mu.Unlock()
	var storeErr error
	if held.left == 0 && !held.spent {
		share, ok, err := 0, true, error(nil)
		if l.store == nil {
			share = held.next
		} else {
			share, ok, err = l.store.Take(ctx, l.name+":"+key+":"+strconv.FormatInt(starts.Unix(), 10), held.next, l.shares, ends)
		}
		switch {
		case err != nil:
			storeErr = err
			granted := min(l.block, l.limit.Requests-held.total)
			held.total, held.left = held.total+granted, granted
			held.spent = held.total >= l.limit.Requests
		case !ok || share < held.next || share >= l.shares:
			held.total, held.spent = l.limit.Requests, true
		default:
			// The last share is what the others leave of the limit.
			held.left = min(l.block, l.limit.Requests-share*l.block)
			held.next, held.total = share+1, share*l.block+held.left
			held.spent = held.next == l.shares
		}
	}
	d := LimitDecision{
		Allowed: held.left > 0, Name: l.name, Limit: l.limit.Requests, Window: l.limit.Window,
		Reset: ends, ResetAfter: ends.Sub(at), StoreErr: storeErr,
	}
	if d.Allowed {
		held.left--
	} else {
		d.RetryAfter = d.ResetAfter
		d.FirstRefusal = !held.refused
		held.refused = true
	}
	d.Remaining = max(l.limit.Requests-held.total+held.left, 0)
	return d
}

func (l *Limiter) lease(key string, at, ends time.Time) *lease {
	l.mu.Lock()
	defer l.mu.Unlock()
	held := l.leases[key]
	if held != nil && held.ends.Equal(ends) {
		return held
	}
	if held == nil && len(l.leases) >= maxKeys {
		for other, old := range l.leases {
			if !at.Before(old.ends) {
				delete(l.leases, other)
			}
		}
		if len(l.leases) >= maxKeys {
			clear(l.leases)
		}
	}
	held = &lease{ends: ends}
	l.leases[key] = held
	return held
}
