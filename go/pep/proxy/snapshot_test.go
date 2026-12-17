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

package proxy

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func writeKeyFile(t *testing.T, name string) string {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(key)), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSnapshotMintOpen(t *testing.T) {
	snap, err := newSnapshotter(writeKeyFile(t, "key"), "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := snap.mint("sid-1", map[string]any{"sub": "u1", "email": "u@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	c, ok := snap.open(tok)
	if !ok {
		t.Fatal("open failed for a valid snapshot")
	}
	if c.SID != "sid-1" || c.Identity["email"] != "u@example.com" {
		t.Errorf("claims = %+v", c)
	}
}

// Server rule 10: sealed client-side state carries its expiry.
func TestServerRule10_SnapshotExpired(t *testing.T) {
	snap, _ := newSnapshotter(writeKeyFile(t, "key"), "", -time.Minute) // already expired
	tok, _ := snap.mint("sid", map[string]any{"sub": "u"})
	if _, ok := snap.open(tok); ok {
		t.Error("expired snapshot opened")
	}
}

// Server rule 10: sealed client-side state opens only under its key and unaltered.
func TestServerRule10_SnapshotWrongKeyAndTamper(t *testing.T) {
	a, _ := newSnapshotter(writeKeyFile(t, "a"), "", time.Hour)
	b, _ := newSnapshotter(writeKeyFile(t, "b"), "", time.Hour)
	tok, _ := a.mint("sid", map[string]any{"sub": "u"})
	if _, ok := b.open(tok); ok {
		t.Error("snapshot opened with the wrong key")
	}
	if _, ok := a.open(tok[:len(tok)-2] + "xy"); ok {
		t.Error("tampered snapshot opened (AEAD should reject)")
	}
}

func TestSnapshotRotationPreviousKey(t *testing.T) {
	oldPath, newPath := writeKeyFile(t, "old"), writeKeyFile(t, "new")
	oldSnap, _ := newSnapshotter(oldPath, "", time.Hour)
	tok, _ := oldSnap.mint("sid", map[string]any{"sub": "u"})
	// After rotation: primary = new, previous = old → a token minted with the old key still opens.
	rotated, _ := newSnapshotter(newPath, oldPath, time.Hour)
	if _, ok := rotated.open(tok); !ok {
		t.Error("snapshot minted with the previous key should still open during rotation")
	}
}

func TestSnapshotDisabledWhenNoKey(t *testing.T) {
	snap, err := newSnapshotter("", "", time.Hour)
	if err != nil || snap != nil {
		t.Errorf("no key path should yield a nil snapshotter, got snap=%v err=%v", snap, err)
	}
}

func TestMemoryRevocations_HoldUntilTheirTime(t *testing.T) {
	r := NewMemoryRevocations(nil)
	if revoked, err := r.Revoked(t.Context(), "a"); revoked || err != nil {
		t.Error("not revoked yet")
	}
	_ = r.Revoke(t.Context(), "a", time.Now().Add(time.Hour))
	if revoked, err := r.Revoked(t.Context(), "a"); !revoked || err != nil {
		t.Error("should be revoked")
	}
	_ = r.Revoke(t.Context(), "b", time.Now().Add(-time.Minute))
	if revoked, _ := r.Revoked(t.Context(), "b"); revoked {
		t.Error("expired revocation entry should self-evict")
	}
}

// TestForwardAuth_SnapshotFastPath proves /oauth2/auth authenticates from the snapshot cookie alone — there
// is NO session in kv — so the fast path never touches the store; and that revocation flips it to 401.
func TestForwardAuth_SnapshotFastPath(t *testing.T) {
	s, err := New(Config{
		Backend:         &fakeBackend{},
		Access:          anyone,
		Sessions:        newMemorySessions(),
		Revocations:     NewMemoryRevocations(nil),
		CookieName:      "TEST-SID",
		SnapshotKeyPath: writeKeyFile(t, "key"),
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.snap.mint("sid-x", map[string]any{"iss": testIssuer, "sub": "user-1"})
	if err != nil {
		t.Fatal(err)
	}
	newReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/oauth2/auth", nil)
		req.AddCookie(&http.Cookie{Name: s.snapCookie.Name, Value: tok}) //nolint:gosec // request cookie in a test: only name and value go on the wire
		return req
	}

	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, newReq())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("snapshot fast path = %d, want 202 (no stored session exists)", rec.Code)
	}
	if got := rec.Header().Get("X-Auth-Request-User"); got != "user-1" {
		t.Errorf("X-Auth-Request-User = %q, want user-1", got)
	}

	_ = s.revocations.Revoke(t.Context(), "sid-x", time.Now().Add(time.Hour))
	rec2 := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec2, newReq())
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("revoked snapshot = %d, want 401", rec2.Code)
	}
}

// The sealed payload is the same bytes for the same session, with the identity's members in order, as v1 wrote it.
func TestSnapshotPayloadIsDeterministic(t *testing.T) {
	snap, err := newSnapshotter(writeKeyFile(t, "key"), "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	snap.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	identity := map[string]any{"sub": "u", "acr": "a", "given_name": "g", "family_name": "f", "org": map[string]any{"z": 1.0, "a": 2.0}}
	const want = `{"sid":"s","id":{"acr":"a","family_name":"f","given_name":"g","org":{"a":2,"z":1},"sub":"u"},"iat":1800000000,"exp":1800003600}`
	for range 20 {
		token, err := snap.mint("s", identity)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := jose.ParseEncryptedCompact(token, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A256GCM})
		if err != nil {
			t.Fatal(err)
		}
		payload, err := sealed.Decrypt(snap.encKey)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(payload); got != want {
			t.Fatalf("payload = %s, want %s", got, want)
		}
	}
}
