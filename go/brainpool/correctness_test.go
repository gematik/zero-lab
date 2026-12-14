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

package brainpool_test

import (
	"bytes"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/gematik/zero-lab/go/brainpool"
)

// A certificate whose subject public key does not decode to a point on the
// curve must be an error, not a certificate carrying a nil-coordinate key.
func TestParseCertificate_RejectsInvalidPublicKeyPoint(t *testing.T) {
	block, _ := pem.Decode(testCertBytes)
	der := append([]byte(nil), block.Bytes...)
	cert, err := brainpool.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	// The SPKI ends with the uncompressed point 0x04‖X‖Y; corrupt the last
	// byte of Y so (X, Y) is no longer on the curve.
	spki := cert.RawSubjectPublicKeyInfo
	if len(spki) < 65 || spki[len(spki)-64-1] != 0x04 {
		t.Fatalf("SPKI does not end with an uncompressed P-256 point: %X", spki)
	}
	tampered := append([]byte(nil), der...)
	off := bytes.Index(der, spki)
	if off < 0 {
		t.Fatal("RawSubjectPublicKeyInfo is not a slice of the DER")
	}
	tampered[off+len(spki)-1] ^= 0x01

	_, err = brainpool.ParseCertificate(tampered)
	if err == nil || !strings.Contains(err.Error(), "not on brainpoolP256r1") {
		t.Fatalf("ParseCertificate(tampered) = %v, want an error about a point not on brainpoolP256r1", err)
	}
}
