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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gematik/zero-lab/go/kv"
	"github.com/gematik/zero-lab/go/pep/proxy"
)

func writeAccess(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTheExampleOfAccessRulesIsValid(t *testing.T) {
	access, err := loadAccess("access.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(access) < 3 {
		t.Errorf("%d lists of rules", len(access))
	}
}

// Server rule 17: without rules that say who may enter there is no start, and the message names the variable.
func TestServerRule17_WithoutAccessRulesThereIsNoStart(t *testing.T) {
	for name, path := range map[string]string{
		"no file":                     filepath.Join(t.TempDir(), "access.yaml"),
		"an empty file":               writeAccess(t, ""),
		"no rules":                    writeAccess(t, "access: {}\n"),
		"a misspelt field":            writeAccess(t, "access:\n  a:\n    - kind: idpd\n      professions: [\"1.2\"]\n"),
		"another top-level key":       writeAccess(t, "acess:\n  a:\n    - {kind: idpd, any: true}\n"),
		"a condition without a value": writeAccess(t, "access:\n  a:\n    - kind: idpd\n      profession: []\n"),
		"a condition left empty":      writeAccess(t, "access:\n  a:\n    - kind: idpd\n      profession:\n"),
	} {
		if _, err := loadAccess(path); err == nil || !strings.Contains(err.Error(), accessPathEnv) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestServerRule17_ASettingOfThePDPBackendStopsTheStart(t *testing.T) {
	for _, name := range retiredVariables {
		err := refuseRetired(func(asked string) string {
			if asked == name {
				return "x"
			}
			return ""
		})
		if err == nil || !strings.HasPrefix(err.Error(), name+" ") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := refuseRetired(func(string) string { return "" }); err != nil {
		t.Error(err)
	}
}

func TestIdentityHeadersAreNamed(t *testing.T) {
	if got, err := identityHeaders("ti_id, identity"); err != nil || !slices.Equal(got, []proxy.ExtraHeader{proxy.ExtraTIID, proxy.ExtraIdentity}) {
		t.Errorf("%v, %v", got, err)
	}
	for _, value := range []string{"kvnr", "ti_id,", "TI_ID"} {
		if _, err := identityHeaders(value); err == nil || !strings.Contains(err.Error(), identityHeadersEnv) {
			t.Errorf("%q: %v", value, err)
		}
	}
}

func TestHealthListenerTakesAnAddress(t *testing.T) {
	for value, want := range map[string]string{"": "", "http://0.0.0.0:8081": "0.0.0.0:8081", "http://[::]:8081": "[::]:8081"} {
		if got, err := healthListenFromEnv(func(string) string { return value }); err != nil || got != want {
			t.Errorf("%q: %q, %v", value, got, err)
		}
	}
	for _, value := range []string{"0.0.0.0:8081", "https://0.0.0.0:8081", "http://pod:8081", "http://0.0.0.0", "http://0.0.0.0:8081/health", "http://a:b@0.0.0.0:8081"} {
		if _, err := healthListenFromEnv(func(string) string { return value }); err == nil {
			t.Errorf("%q accepted", value)
		}
	}
}

// probedStore answers, fails or hangs.
type probedStore struct {
	kv.Store
	mu    sync.Mutex
	err   error
	hangs bool
}

func (s *probedStore) become(err error, hangs bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err, s.hangs = err, hangs
}

func (s *probedStore) Get(ctx context.Context, _ string) ([]byte, bool, error) {
	s.mu.Lock()
	err, hangs := s.err, s.hangs
	s.mu.Unlock()
	if hangs {
		<-ctx.Done()
		return nil, false, ctx.Err()
	}
	return nil, false, err
}

func probe(h http.Handler, method, path string) int {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec.Code
}

// Server rule 31: a store that fails or hangs makes the server not ready and leaves it alive, and no probe waits.
func TestServerRule31_ReadinessFollowsTheStoreAndLivenessDoesNot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &probedStore{}
		h := newHealth(store, slog.New(slog.DiscardHandler))
		if probe(h, http.MethodGet, "/readyz") != http.StatusServiceUnavailable {
			t.Error("ready before the first check")
		}
		ctx, stop := context.WithCancel(t.Context())
		go h.watch(ctx)
		synctest.Wait()
		expect := func(when string, ready int) {
			t.Helper()
			before := time.Now()
			if got := probe(h, http.MethodGet, "/readyz"); got != ready {
				t.Errorf("%s: /readyz = %d, want %d", when, got, ready)
			}
			if got := probe(h, http.MethodGet, "/livez"); got != http.StatusOK {
				t.Errorf("%s: /livez = %d", when, got)
			}
			if time.Since(before) != 0 {
				t.Errorf("%s: a probe waited", when)
			}
		}
		turn := func() { time.Sleep(healthEvery + healthTimeout); synctest.Wait() }

		expect("with the store", http.StatusOK)
		store.become(errors.New("down"), false)
		turn()
		expect("without the store", http.StatusServiceUnavailable)
		store.become(nil, false)
		turn()
		expect("with the store again", http.StatusOK)
		store.become(nil, true)
		turn()
		expect("while the store hangs", http.StatusServiceUnavailable)
		store.become(nil, false)
		turn()
		stop()
		synctest.Wait()
		expect("while the server stops", http.StatusServiceUnavailable)
	})
}

func TestHealthAnswersItsTwoPathsOnly(t *testing.T) {
	h := newHealth(kv.NewMemory(), slog.New(slog.DiscardHandler))
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{http.MethodHead, "/livez", http.StatusOK},
		{http.MethodPost, "/livez", http.StatusMethodNotAllowed},
		{http.MethodGet, "/livez/", http.StatusNotFound},
		{http.MethodGet, "/", http.StatusNotFound},
	} {
		if got := probe(h, c.method, c.path); got != c.want {
			t.Errorf("%s %s = %d, want %d", c.method, c.path, got, c.want)
		}
	}
	teapot := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	if before := h.before(teapot); probe(before, http.MethodGet, "/livez") != http.StatusOK || probe(before, http.MethodGet, "/oauth2/auth") != http.StatusTeapot {
		t.Error("the probes stand in the way of the server, or the server in theirs")
	}
}
