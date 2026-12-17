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

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/gematik/zero-lab/go/kv"
)

const healthListenURLEnv = "PEP_HEALTH_LISTEN_URL"

const (
	healthEvery   = 5 * time.Second
	healthTimeout = 2 * time.Second
	// healthKey is never written; the question whether it is there needs an answer of the store.
	healthKey = "pep:health"
)

// healthListenFromEnv reads the address of the health endpoints' own listener, "" for none. They answer without
// authentication and say nothing but whether the server serves, so the listener is plain http.
func healthListenFromEnv(getenv func(string) string) (string, error) {
	raw := getenv(healthListenURLEnv)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Port() == "" {
		return "", fmt.Errorf("%s: http://address:port, such as http://0.0.0.0:8081", healthListenURLEnv)
	}
	if _, err := netip.ParseAddr(u.Hostname()); err != nil {
		return "", fmt.Errorf("%s binds an address, not a name", healthListenURLEnv)
	}
	return u.Host, nil
}

// health answers the probes (servers.md rule 31): /livez as long as the process answers, /readyz while the store
// does. A check in the background asks the store and a probe reads its result, so that a store that hangs holds no
// probe.
type health struct {
	store kv.Store
	log   *slog.Logger
	ready atomic.Bool
}

func newHealth(store kv.Store, log *slog.Logger) *health {
	return &health{store: store, log: log}
}

// watch checks the store until ctx ends; the server is not ready from then on.
func (h *health) watch(ctx context.Context) {
	ticker := time.NewTicker(healthEvery)
	defer ticker.Stop()
	for {
		h.check(ctx)
		select {
		case <-ctx.Done():
			h.set(errors.New("the server is stopping"))
			return
		case <-ticker.C:
		}
	}
}

func (h *health) check(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	_, _, err := h.store.Get(ctx, healthKey)
	h.set(err)
}

func (h *health) set(err error) {
	ready := err == nil
	if h.ready.Swap(ready) == ready {
		return
	}
	if ready {
		h.log.Info("ready")
	} else {
		h.log.Warn("not ready", "error", err)
	}
}

// ServeHTTP answers the two probe paths and nothing else.
func (h *health) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ok := true
	switch r.URL.Path {
	case "/livez":
	case "/readyz":
		ok = h.ready.Load()
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

// before answers the probe paths ahead of next, whose check of the Host a probe, which names the pod's address,
// cannot pass.
func (h *health) before(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/livez" || r.URL.Path == "/readyz" {
			h.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
