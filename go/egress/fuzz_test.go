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
	"encoding/binary"
	"slices"
	"testing"
)

// FuzzWebCheck feeds any bytes as the chain a server presents, up to four certificates each behind a
// two-byte big-endian length, to the web profile with the corpus's root and no revocation source.
// Invariants: it never panics, and whatever comes out valid carries revocation_unavailable and is not
// reused (TLSV-044, TLSV-050). The seeds are corpus chains.
func FuzzWebCheck(f *testing.F) {
	frame := func(names ...string) []byte {
		var data []byte
		for _, der := range corpusChain(f, names...) {
			data = binary.BigEndian.AppendUint16(data, uint16(len(der)))
			data = append(data, der...)
		}
		return data
	}
	f.Add(frame("web-p256.pem", "web-ca.pem"))
	f.Add(frame("web-under-weak-ca.pem", "web-ca-1024.pem"))
	f.Add(frame("ti-good.pem", "ti-ca.pem", "ti-root.pem"))
	f.Add([]byte{})
	check := corpusCheck(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		var chain [][]byte
		for len(chain) < 4 && len(data) >= 2 {
			length := min(int(binary.BigEndian.Uint16(data)), len(data)-2)
			chain = append(chain, data[2:2+length])
			data = data[2+length:]
		}
		verdict := check.verify(t.Context(), chain, "www.web.test", nil, at, nil)
		if verdict.Valid() && (!slices.Contains(verdict.Warnings, WarningRevocationUnavailable) || !verdict.ReusableUntil.IsZero()) {
			t.Fatalf("valid without a revocation source, as if it had one: %+v", verdict)
		}
		if verdict.Code == "" {
			t.Fatal("a verdict without a code")
		}
	})
}
