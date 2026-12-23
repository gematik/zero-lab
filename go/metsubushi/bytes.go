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
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

const (
	// digestHeader carries the SHA-256 of a body in hex, as sha256sum prints it: of the answer in /api/bytes
	// (header) and /api/stream (trailer).
	digestHeader = "X-Body-Sha256"
	// seedHeader names the seed of the body, the one asked for or the one the server chose.
	seedHeader = "X-Seed"

	maxSeedLength = 64

	defaultChunk = 16 << 10
	maxChunk     = 1 << 20
	maxDelay     = 10 * time.Second
	// maxStreamDuration bounds chunks times delay, so that one request cannot hold a connection for days.
	maxStreamDuration = 5 * time.Minute
)

// limits are the bounds an operator can move.
type limits struct {
	// maxBytes bounds the body of /api/bytes and /api/stream and every request body.
	maxBytes int64
	// wsMaxMessage bounds one WebSocket message, summed over its fragments.
	wsMaxMessage int64
	// wsIdle is how long a WebSocket connection may stay without a frame from the client.
	wsIdle time.Duration
}

func limitsFromEnv(getenv func(string) string) (limits, error) {
	l := limits{maxBytes: 100 << 20, wsMaxMessage: 1 << 20, wsIdle: 5 * time.Minute}
	for key, dst := range map[string]*int64{
		"METSUBUSHI_MAX_BYTES":            &l.maxBytes,
		"METSUBUSHI_WS_MAX_MESSAGE_BYTES": &l.wsMaxMessage,
	} {
		raw := getenv(key)
		if raw == "" {
			continue
		}
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 {
			return limits{}, fmt.Errorf("%s=%q: want a number of bytes above 0", key, raw)
		}
		*dst = n
	}
	const idleKey = "METSUBUSHI_WS_IDLE_TIMEOUT"
	if raw := getenv(idleKey); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return limits{}, fmt.Errorf("%s=%q: want a duration above 0, such as 5m", idleKey, raw)
		}
		l.wsIdle = d
	}
	return l, nil
}

// limitBody bounds every request body, so that the echo's digest cannot be kept running without end.
func limitBody(maxBytes int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		next.ServeHTTP(w, r)
	})
}

// keyStream is the body of a seed: the AES-256-CTR key stream under the key SHA-256(seed), counter from zero.
// A client can compute it with any crypto library or with openssl, it costs no memory and little CPU, and a
// shorter body is the beginning of a longer one. It protects nothing, so the fixed counter is no weakness.
type keyStream struct {
	stream cipher.Stream
}

func newKeyStream(seed string) (keyStream, error) {
	key := sha256.Sum256([]byte(seed))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return keyStream{}, err
	}
	var counter [aes.BlockSize]byte
	return keyStream{stream: cipher.NewCTR(block, counter[:])}, nil
}

func (k keyStream) Read(p []byte) (int, error) {
	clear(p)
	k.stream.XORKeyStream(p, p)
	return len(p), nil
}

// bodyRequest reads what /api/bytes and /api/stream share: the length in the path and the seed.
func bodyRequest(r *http.Request, maxBytes int64) (n int64, seed string, err error) {
	n, err = strconv.ParseInt(r.PathValue("n"), 10, 64)
	if err != nil || n < 0 || n > maxBytes {
		return 0, "", fmt.Errorf("the number of bytes must be between 0 and %d", maxBytes)
	}
	query := r.URL.Query()
	if !query.Has("seed") {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return 0, "", err
		}
		return n, hex.EncodeToString(random[:]), nil
	}
	seed = query.Get("seed")
	if !isSeed(seed) {
		return 0, "", fmt.Errorf("seed must be 1 to %d of the characters A-Z a-z 0-9 . _ -", maxSeedLength)
	}
	return n, seed, nil
}

// isSeed keeps a seed to what can be sent back in a header and typed into a URL unescaped.
func isSeed(seed string) bool {
	if seed == "" || len(seed) > maxSeedLength {
		return false
	}
	for _, c := range []byte(seed) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

func badRequest(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
}

// handleBytes answers n bytes with their length and digest ahead of them. The digest is known before the body
// only by generating the body twice, once into the hash and once onto the wire: that costs CPU and no memory,
// and gives a client the digest even where a gateway drops trailers.
func handleBytes(l limits) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n, seed, err := bodyRequest(r, l.maxBytes)
		if err != nil {
			badRequest(w, err)
			return
		}
		digest := sha256.New()
		if err := copyBody(digest, seed, n); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		w.Header().Set(seedHeader, seed)
		w.Header().Set(digestHeader, hex.EncodeToString(digest.Sum(nil)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		// An error here is the client's having left; the status is sent, so there is nothing to answer.
		_ = copyBody(w, seed, n)
	}
}

func copyBody(dst io.Writer, seed string, n int64) error {
	src, err := newKeyStream(seed)
	if err != nil {
		return err
	}
	_, err = io.CopyN(dst, src, n)
	return err
}

// handleStream answers n bytes without announcing their length, in chunks that are each flushed and, with a
// delay, sent apart: what shows whether a gateway buffers an answer, and when its timeouts strike.
func handleStream(l limits) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n, seed, err := bodyRequest(r, l.maxBytes)
		if err != nil {
			badRequest(w, err)
			return
		}
		query := r.URL.Query()
		chunk := int64(defaultChunk)
		if query.Has("chunk") {
			chunk, err = strconv.ParseInt(query.Get("chunk"), 10, 64)
			if err != nil || chunk < 1 || chunk > maxChunk {
				badRequest(w, fmt.Errorf("chunk must be between 1 and %d bytes", maxChunk))
				return
			}
		}
		var delay time.Duration
		if query.Has("delay") {
			ms, err := strconv.ParseInt(query.Get("delay"), 10, 64)
			if err != nil || ms < 0 || ms > maxDelay.Milliseconds() {
				badRequest(w, fmt.Errorf("delay must be between 0 and %d milliseconds", maxDelay.Milliseconds()))
				return
			}
			delay = time.Duration(ms) * time.Millisecond
		}
		chunks := (n + chunk - 1) / chunk
		if time.Duration(chunks)*delay > maxStreamDuration {
			badRequest(w, fmt.Errorf("%d chunks %s apart last longer than %s", chunks, delay, maxStreamDuration))
			return
		}
		src, err := newKeyStream(seed)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set(seedHeader, seed)
		w.Header().Set("Trailer", digestHeader)
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		// Flushing before the first chunk sends the header at once and keeps net/http from announcing the
		// length of a body that fits its buffer.
		flush(w)

		digest := sha256.New()
		buf := make([]byte, min(chunk, n))
		for sent := int64(0); sent < n; {
			part := buf[:min(chunk, n-sent)]
			_, _ = src.Read(part)
			digest.Write(part)
			if _, err := w.Write(part); err != nil {
				return
			}
			flush(w)
			sent += int64(len(part))
			if delay > 0 && sent < n {
				select {
				case <-time.After(delay):
				case <-r.Context().Done():
					return
				}
			}
		}
		w.Header().Set(digestHeader, hex.EncodeToString(digest.Sum(nil)))
	}
}

func flush(w http.ResponseWriter) {
	_ = http.NewResponseController(w).Flush()
}

// writeEcho answers the request as it arrived and what its body was: the length and the digest, never the body,
// which is read through the hash and not held.
func writeEcho(w http.ResponseWriter, r *http.Request) {
	doc := echo(r)
	digest := sha256.New()
	n, err := io.Copy(digest, r.Body)
	if err != nil {
		if tooLarge, ok := errors.AsType[*http.MaxBytesError](err); ok {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
				"error": fmt.Sprintf("the request body is larger than %d bytes", tooLarge.Limit),
			})
			return
		}
		badRequest(w, fmt.Errorf("reading the request body: %w", err))
		return
	}
	doc["bodyLength"] = n
	doc["bodySha256"] = hex.EncodeToString(digest.Sum(nil))
	writeJSON(w, http.StatusOK, doc)
}
