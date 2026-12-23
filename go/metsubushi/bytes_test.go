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
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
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

// TestBytesAnswersTheLengthAskedForWithItsDigest shows what a client behind a gateway checks a large answer by:
// as many bytes as the path names, announced in Content-Length, and their SHA-256 in a header that arrives
// before the body.
func TestBytesAnswersTheLengthAskedForWithItsDigest(t *testing.T) {
	h := newHandler(testLimits)
	for _, n := range []int{0, 1, 1000, 100_000, 1 << 20} {
		w := get(t, h, "/api/bytes/"+strconv.Itoa(n)+"?seed=1")
		if w.Code != http.StatusOK {
			t.Fatalf("n=%d: status %d: %s", n, w.Code, w.Body)
		}
		if got := w.Header().Get("Content-Type"); got != "application/octet-stream" {
			t.Fatalf("n=%d: Content-Type %q", n, got)
		}
		if got := w.Header().Get("Content-Length"); got != strconv.Itoa(n) {
			t.Fatalf("n=%d: Content-Length %q", n, got)
		}
		if w.Body.Len() != n {
			t.Fatalf("n=%d: body of %d bytes", n, w.Body.Len())
		}
		if got, want := w.Header().Get(digestHeader), sha256Hex(w.Body.Bytes()); got != want {
			t.Fatalf("n=%d: %s %q, body hashes to %s", n, digestHeader, got, want)
		}
	}
}

// TestBytesWithASeedAreAES256CTROverZeros pins the body to what the README tells a client to compute: the
// AES-256-CTR key stream under the key SHA-256(seed) from a zero counter, so the same seed gives the same bytes
// from every version and every pod, and a shorter answer is the beginning of a longer one. The expected bytes
// are openssl's: head -c 48 /dev/zero | openssl enc -aes-256-ctr -K $(printf %s kilo | sha256sum) -iv 00…00.
func TestBytesWithASeedAreAES256CTROverZeros(t *testing.T) {
	h := newHandler(testLimits)
	want, err := hex.DecodeString("5e4e6086364a7cac09da93436d768840988760a1c8d17395e62ceb1c22fc55cc7a78be610d04c9d576f4a166920f46e1")
	if err != nil {
		t.Fatal(err)
	}

	w := get(t, h, "/api/bytes/48?seed=kilo")
	if !bytes.Equal(w.Body.Bytes(), want) {
		t.Fatalf("body %x is not the AES-256-CTR key stream of the seed", w.Body.Bytes())
	}
	if got := w.Header().Get(seedHeader); got != "kilo" {
		t.Fatalf("%s %q, want kilo", seedHeader, got)
	}
	long := get(t, h, "/api/bytes/5000?seed=kilo").Body.Bytes()
	if !bytes.HasPrefix(long, want) {
		t.Fatal("48 bytes are not the first 48 of 5000 under the same seed")
	}
	if other := get(t, h, "/api/bytes/5000?seed=lima"); bytes.Equal(other.Body.Bytes(), long) {
		t.Fatal("another seed gave the same body")
	}
}

// TestBytesWithoutASeedAreRandomAndNameTheirSeed shows that two answers differ when no seed is given, and that
// the seed the server chose is in the answer, so the same body can be asked for again.
func TestBytesWithoutASeedAreRandomAndNameTheirSeed(t *testing.T) {
	h := newHandler(testLimits)
	first := get(t, h, "/api/bytes/4096")
	second := get(t, h, "/api/bytes/4096")
	if bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Fatal("two answers without a seed are the same")
	}
	if got, want := first.Header().Get(digestHeader), sha256Hex(first.Body.Bytes()); got != want {
		t.Fatalf("%s %q, body hashes to %s", digestHeader, got, want)
	}
	seed := first.Header().Get(seedHeader)
	if seed == "" {
		t.Fatalf("no %s", seedHeader)
	}
	again := get(t, h, "/api/bytes/4096?seed="+seed)
	if !bytes.Equal(again.Body.Bytes(), first.Body.Bytes()) {
		t.Fatal("the seed of the answer does not give its body again")
	}
}

// TestBytesAndStreamRefuseWhatIsOutOfBounds shows 400 for a length above the configured bound or not a length at
// all, a seed that is not a short token, and a chunk size, delay or duration outside their bounds.
func TestBytesAndStreamRefuseWhatIsOutOfBounds(t *testing.T) {
	h := newHandler(testLimits)
	for _, target := range []string{
		"/api/bytes/1048577",
		"/api/bytes/-1",
		"/api/bytes/ten",
		"/api/bytes/99999999999999999999",
		"/api/bytes/10?seed=",
		"/api/bytes/10?seed=a%20b",
		"/api/bytes/10?seed=" + strings.Repeat("a", 65),
		"/api/stream/1048577",
		"/api/stream/ten",
		"/api/stream/10?seed=a%0Ab",
		"/api/stream/10?chunk=0",
		"/api/stream/10?chunk=-1",
		"/api/stream/10?chunk=x",
		"/api/stream/10?chunk=1048577",
		"/api/stream/10?delay=-1",
		"/api/stream/10?delay=x",
		"/api/stream/10?delay=10001",
		// 1000 chunks, 1 s apart: longer than a stream may last.
		"/api/stream/1000?chunk=1&delay=1000",
	} {
		w := get(t, h, target)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", target, w.Code)
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || doc["error"] == nil {
			t.Errorf("%s: body %q is not a JSON error", target, w.Body)
		}
	}
}

type discardResponse struct {
	header  http.Header
	written int64
}

func (d *discardResponse) Header() http.Header { return d.header }
func (d *discardResponse) WriteHeader(int)     {}
func (d *discardResponse) Write(p []byte) (int, error) {
	d.written += int64(len(p))
	return len(p), nil
}

// TestBytesAreNotHeldInMemory shows that an answer of 64 MiB allocates a small fraction of its size: the body is
// generated as it is written, so the pod's memory does not grow with what a client asks for.
func TestBytesAreNotHeldInMemory(t *testing.T) {
	const n = 64 << 20
	h := newHandler(limits{maxBytes: n, wsMaxMessage: 1024, wsIdle: time.Second})
	for _, path := range []string{"/api/bytes/", "/api/stream/"} {
		for _, format := range []string{"binary", "hex"} {
			w := &discardResponse{header: http.Header{}}
			r := httptest.NewRequest(http.MethodGet, path+strconv.Itoa(n)+"?seed=1&chunk=1048576&format="+format, nil)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			h.ServeHTTP(w, r)
			runtime.ReadMemStats(&after)
			if w.written != n {
				t.Fatalf("%s: wrote %d bytes, want %d", path, w.written, n)
			}
			if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 4<<20 {
				t.Fatalf("%s: allocated %d bytes for an answer of %d", path, allocated, n)
			}
		}
	}
}

// TestStreamAnswersChunkedWithTheDigestInATrailer shows the answer a gateway cannot know the length of: no
// Content-Length, the same bytes as /api/bytes under the same seed, and their SHA-256 after the body.
func TestStreamAnswersChunkedWithTheDigestInATrailer(t *testing.T) {
	h := newHandler(testLimits)
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/api/stream/100000?seed=kilo&chunk=777")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if resp.ContentLength != -1 || len(resp.TransferEncoding) != 1 || resp.TransferEncoding[0] != "chunked" {
		t.Fatalf("Content-Length %d, Transfer-Encoding %v, want none and chunked", resp.ContentLength, resp.TransferEncoding)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("Content-Type %q", got)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	want := get(t, h, "/api/bytes/100000?seed=kilo").Body.Bytes()
	if !bytes.Equal(body, want) {
		t.Fatalf("the stream of %d bytes differs from /api/bytes under the same seed", len(body))
	}
	if got := resp.Trailer.Get(digestHeader); got != sha256Hex(body) {
		t.Fatalf("trailer %s %q, body hashes to %s", digestHeader, got, sha256Hex(body))
	}
}

// TestStreamSendsEachChunkWhenItIsDueNotAtTheEnd shows what makes a gateway's buffering visible: with a delay,
// the first chunk reaches the client long before the last, each in a chunk of its own.
func TestStreamSendsEachChunkWhenItIsDueNotAtTheEnd(t *testing.T) {
	srv := httptest.NewServer(newHandler(testLimits))
	defer srv.Close()

	start := time.Now()
	resp, err := srv.Client().Get(srv.URL + "/api/stream/30?chunk=10&delay=200")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 64)
	n, err := resp.Body.Read(buf)
	if err != nil || n != 10 {
		t.Fatalf("first read: %d bytes, %v; want the first chunk of 10", n, err)
	}
	if first := time.Since(start); first > 180*time.Millisecond {
		t.Fatalf("the first chunk took %v: it waited for the second", first)
	}
	rest, err := io.ReadAll(resp.Body)
	if err != nil || len(rest) != 20 {
		t.Fatalf("rest: %d bytes, %v", len(rest), err)
	}
	if total := time.Since(start); total < 400*time.Millisecond {
		t.Fatalf("three chunks 200 ms apart arrived within %v", total)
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

// TestEchoRefusesARequestBodyAboveTheBound shows 413 for a body larger than METSUBUSHI_MAX_BYTES, so a client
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

// TestLimitsFromEnvReadsBoundsAndRefusesNonsense shows the defaults, each variable, and that a value the
// operator mistyped stops the start instead of silently becoming the default.
func TestLimitsFromEnvReadsBoundsAndRefusesNonsense(t *testing.T) {
	env := map[string]string{}
	getenv := func(key string) string { return env[key] }

	got, err := limitsFromEnv(getenv)
	if err != nil {
		t.Fatal(err)
	}
	if want := (limits{maxBytes: 100 << 20, wsMaxMessage: 1 << 20, wsIdle: 5 * time.Minute}); got != want {
		t.Fatalf("defaults %+v, want %+v", got, want)
	}

	env = map[string]string{
		"METSUBUSHI_MAX_BYTES":            "2048",
		"METSUBUSHI_WS_MAX_MESSAGE_BYTES": "512",
		"METSUBUSHI_WS_IDLE_TIMEOUT":      "90s",
	}
	got, err = limitsFromEnv(getenv)
	if err != nil {
		t.Fatal(err)
	}
	if want := (limits{maxBytes: 2048, wsMaxMessage: 512, wsIdle: 90 * time.Second}); got != want {
		t.Fatalf("from the environment %+v, want %+v", got, want)
	}

	for key, value := range map[string]string{
		"METSUBUSHI_MAX_BYTES":            "100MiB",
		"METSUBUSHI_WS_MAX_MESSAGE_BYTES": "0",
		"METSUBUSHI_WS_IDLE_TIMEOUT":      "-1s",
	} {
		env = map[string]string{key: value}
		if _, err := limitsFromEnv(getenv); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s=%s: error %v, want one naming the variable", key, value, err)
		}
	}
}

// TestBytesAndStreamAsHexAreTheHexOfTheBinaryBody shows the body for a client that carries text only: with
// format=hex it is exactly n lowercase hexadecimal digits, the encoding of the binary body under the same seed
// cut to n, an odd n included, announced as text, and the digest is of the body as sent.
func TestBytesAndStreamAsHexAreTheHexOfTheBinaryBody(t *testing.T) {
	h := newHandler(testLimits)
	srv := httptest.NewServer(h)
	defer srv.Close()

	for _, n := range []int{0, 1, 2, 7, 1000, 8191, 8193, 100_001} {
		binary := get(t, h, "/api/bytes/"+strconv.Itoa((n+1)/2)+"?seed=kilo").Body.Bytes()
		want := hex.EncodeToString(binary)[:n]

		w := get(t, h, "/api/bytes/"+strconv.Itoa(n)+"?seed=kilo&format=hex")
		if w.Code != http.StatusOK {
			t.Fatalf("n=%d: status %d: %s", n, w.Code, w.Body)
		}
		if got := w.Header().Get("Content-Type"); got != "text/plain; charset=us-ascii" {
			t.Fatalf("n=%d: Content-Type %q", n, got)
		}
		if got := w.Header().Get("Content-Length"); got != strconv.Itoa(n) {
			t.Fatalf("n=%d: Content-Length %q", n, got)
		}
		if w.Body.String() != want {
			t.Fatalf("n=%d: the body of %d characters is not the hex of the binary body", n, w.Body.Len())
		}
		if got := w.Header().Get(digestHeader); got != sha256Hex([]byte(want)) {
			t.Fatalf("n=%d: %s %q, body hashes to %s", n, digestHeader, got, sha256Hex([]byte(want)))
		}

		resp, err := srv.Client().Get(srv.URL + "/api/stream/" + strconv.Itoa(n) + "?seed=kilo&format=hex&chunk=333")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != want {
			t.Fatalf("n=%d: the stream of %d characters is not the hex of the binary body", n, len(body))
		}
		if got := resp.Header.Get("Content-Type"); got != "text/plain; charset=us-ascii" || resp.ContentLength != -1 {
			t.Fatalf("n=%d: stream Content-Type %q, Content-Length %d", n, got, resp.ContentLength)
		}
		if got := resp.Trailer.Get(digestHeader); got != sha256Hex(body) {
			t.Fatalf("n=%d: trailer %s %q, body hashes to %s", n, digestHeader, got, sha256Hex(body))
		}
	}

	if w := get(t, h, "/api/bytes/1000?seed=kilo&format=binary"); w.Header().Get("Content-Type") != "application/octet-stream" ||
		!bytes.Equal(w.Body.Bytes(), get(t, h, "/api/bytes/1000?seed=kilo").Body.Bytes()) {
		t.Fatal("format=binary is not the body without a format")
	}
}

// TestBytesAndStreamRefuseAnUnknownFormat shows 400 for a format that is neither binary nor hex, instead of
// a body the client did not ask for.
func TestBytesAndStreamRefuseAnUnknownFormat(t *testing.T) {
	h := newHandler(testLimits)
	for _, target := range []string{
		"/api/bytes/10?format=base64",
		"/api/bytes/10?format=",
		"/api/bytes/10?format=HEX",
		"/api/stream/10?format=text",
	} {
		if w := get(t, h, target); w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", target, w.Code)
		}
	}
}
