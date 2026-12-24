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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// limits bound what one request can ask of the server.
type limits struct {
	// maxBytes bounds the body of /api/bytes and every request body.
	maxBytes int64
	// wsMaxMessage bounds one WebSocket message, summed over its fragments.
	wsMaxMessage int64
	// wsIdle is how long a WebSocket connection may stay without a frame from the client.
	wsIdle time.Duration
}

var defaultLimits = limits{maxBytes: 100 << 20, wsMaxMessage: 1 << 20, wsIdle: 5 * time.Minute}

// handleBytes answers n characters a client can compute itself: the lowercase hex of SHA-256(seed ":" i) for
// i = 0, 1, …, cut to n. It is text, so that a client or gateway that treats a body as text carries it
// unchanged, and it never repeats, so that a lost, doubled or reordered part shows.
func handleBytes(l limits) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.ParseInt(r.PathValue("n"), 10, 64)
		if err != nil || n < 0 || n > l.maxBytes {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": fmt.Sprintf("the number of bytes must be between 0 and %d", l.maxBytes),
			})
			return
		}
		seed := r.URL.Query().Get("seed")
		w.Header().Set("Content-Type", "text/plain; charset=us-ascii")
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		var block [2 * sha256.Size]byte
		for i := int64(0); n > 0; i++ {
			sum := sha256.Sum256([]byte(seed + ":" + strconv.FormatInt(i, 10)))
			hex.Encode(block[:], sum[:])
			part := block[:min(n, int64(len(block)))]
			if _, err := w.Write(part); err != nil {
				return
			}
			n -= int64(len(part))
		}
	}
}

// writeEcho answers the request as it arrived and what its body was: the length and the digest, never the body,
// which is read through the hash and not held.
func writeEcho(w http.ResponseWriter, r *http.Request) {
	doc := echo(r)
	digest := sha256.New()
	n, err := io.Copy(digest, r.Body)
	if err != nil {
		status := http.StatusBadRequest
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			status = http.StatusRequestEntityTooLarge
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	doc["bodyLength"] = n
	doc["bodySha256"] = hex.EncodeToString(digest.Sum(nil))
	writeJSON(w, http.StatusOK, doc)
}
