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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

var testLimits = limits{maxBytes: 1 << 20, wsMaxMessage: 1024, wsIdle: 5 * time.Second}

func get(t *testing.T, h http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
	return w
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// TestBytesAreWhatAClientComputesFromTheSeed shows what a client behind a gateway checks a large answer by: as
// many characters as the path names, announced in Content-Length, and each of them known from the seed alone.
func TestBytesAreWhatAClientComputesFromTheSeed(t *testing.T) {
	h := newHandler(testLimits)
	want := func(seed string, n int) string {
		var b strings.Builder
		for i := 0; b.Len() < n; i++ {
			b.WriteString(sha256Hex([]byte(seed + ":" + strconv.Itoa(i))))
		}
		return b.String()[:n]
	}
	for _, n := range []int{0, 1, 64, 65, 100_000, 1 << 20} {
		w := get(t, h, "/api/bytes/"+strconv.Itoa(n)+"?seed=zeta")
		if w.Code != http.StatusOK || w.Header().Get("Content-Length") != strconv.Itoa(n) {
			t.Fatalf("%d: status %d, Content-Length %q", n, w.Code, w.Header().Get("Content-Length"))
		}
		if w.Body.String() != want("zeta", n) {
			t.Fatalf("%d: the body is not the one of the seed", n)
		}
	}
	if got := get(t, h, "/api/bytes/128").Body.String(); got != want("", 128) || got == want("zeta", 128) {
		t.Fatalf("without a seed: %q", got)
	}
}

// TestBytesRefuseWhatIsOutOfBounds shows 400 for a length that is no number, below zero or above the bound.
func TestBytesRefuseWhatIsOutOfBounds(t *testing.T) {
	h := newHandler(testLimits)
	for _, n := range []string{"x", "-1", strconv.FormatInt(testLimits.maxBytes+1, 10)} {
		if w := get(t, h, "/api/bytes/"+n); w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", n, w.Code)
		}
	}
}

// TestEchoAnswersLengthAndDigestOfTheRequestBody shows that a large request body comes back as its length and
// SHA-256, beside the fields the echo always had, and not as the body itself.
func TestEchoAnswersLengthAndDigestOfTheRequestBody(t *testing.T) {
	h := newHandler(testLimits)
	body := bytes.Repeat([]byte("zeta"), 100_000)
	for _, target := range []string{"/api/anything?probe=1", "/?probe=1"} {
		r := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body))
		r.Header.Set("X-Userinfo", "from-the-gateway")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", target, w.Code, w.Body)
		}
		if w.Body.Len() > 4096 {
			t.Fatalf("%s: an answer of %d bytes echoes the body", target, w.Body.Len())
		}
		var doc map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc["bodyLength"] != float64(len(body)) || doc["bodySha256"] != sha256Hex(body) {
			t.Fatalf("%s: bodyLength %v bodySha256 %v, want %d %s", target, doc["bodyLength"], doc["bodySha256"], len(body), sha256Hex(body))
		}
		headers, _ := doc["headers"].(map[string]any)
		args, _ := doc["args"].(map[string]any)
		if doc["app"] != "metsubushi" || doc["method"] != http.MethodPost || headers["X-Userinfo"] != "from-the-gateway" || args["probe"] != "1" {
			t.Fatalf("%s: the echo lost a field: %v", target, doc)
		}
	}

	w := get(t, h, "/api/get")
	var doc map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["bodyLength"] != float64(0) || doc["bodySha256"] != sha256Hex(nil) {
		t.Fatalf("without a body: bodyLength %v bodySha256 %v", doc["bodyLength"], doc["bodySha256"])
	}
}

// TestEchoRefusesARequestBodyAboveTheBound shows 413 for a body larger than the bound, so a client
// cannot keep a pod hashing without end.
func TestEchoRefusesARequestBodyAboveTheBound(t *testing.T) {
	h := newHandler(testLimits)
	r := httptest.NewRequest(http.MethodPost, "/api/anything", bytes.NewReader(make([]byte, testLimits.maxBytes+1)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d, want 413", w.Code)
	}
}
