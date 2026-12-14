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

package private_test

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"

	"github.com/gematik/zero-lab/go/brainpool"
	"github.com/gematik/zero-lab/go/brainpool/private"
)

// Sample keys from https://github.com/gematik/erp-e2e-testsuite; the
// certificate of this key is the root package's testdata/smcb.pem.
var testKeyBytes = []byte(`-----BEGIN EC PRIVATE KEY-----
MHgCAQEEID0gGM/y+gETNO9kFWY6vELk9rjq2H/tuZogskG/rpB8oAsGCSskAwMC
CAEBB6FEA0IABGc0iasne1f/tcuTSw4CiRfxZ3LvLsQDuMmbqTO5CuOsXND+n8fV
Q3zyzOv7imMbR7nqdiEFGAHtGNznbsLrU80=
-----END EC PRIVATE KEY-----`)

var testKeyPkcs8Bytes = []byte(`-----BEGIN PRIVATE KEY-----
MIGIAgEAMBQGByqGSM49AgEGCSskAwMCCAEBBwRtMGsCAQEEID0gGM/y+gETNO9k
FWY6vELk9rjq2H/tuZogskG/rpB8oUQDQgAEZzSJqyd7V/+1y5NLDgKJF/Fncu8u
xAO4yZupM7kK46xc0P6fx9VDfPLM6/uKYxtHuep2IQUYAe0Y3OduwutTzQ==
-----END PRIVATE KEY-----`)

func testCert(t *testing.T) []byte {
	t.Helper()
	pemBytes, err := os.ReadFile("../testdata/smcb.pem")
	if err != nil {
		t.Fatal(err)
	}
	return pemBytes
}

func TestSignature(t *testing.T) {
	priv, err := parsePEMKey(testKeyBytes)
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("test")
	r, s, err := ecdsa.Sign(rand.Reader, priv, msg)
	if err != nil {
		t.Fatal(err)
	}

	cert, err := parsePEMCert(testCert(t))
	if err != nil {
		t.Fatal(err)
	}

	ecdsaPubKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("failed to convert public key to ECDSA public key")
	}

	if !ecdsa.Verify(ecdsaPubKey, msg, r, s) {
		t.Fatal("signature didn't verify.")
	}
}

func TestParsePrivateKeyPEM(t *testing.T) {
	_, err := private.ParsePrivateKeyPEM(testKeyBytes)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM failed: %v", err)
	}
}

func TestParsePrivateKeyPkcs8PEM(t *testing.T) {
	_, err := private.ParsePrivateKeyPEM(testKeyPkcs8Bytes)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM failed: %v", err)
	}
}

func parsePEMKey(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	pemBlock, _ := pem.Decode(pemBytes)
	if pemBlock == nil {
		return nil, nil
	}

	return private.ParseECPrivateKey(pemBlock.Bytes)
}

func parsePEMCert(pemBytes []byte) (*x509.Certificate, error) {
	pemBlock, _ := pem.Decode(pemBytes)
	if pemBlock == nil {
		return nil, nil
	}

	return brainpool.ParseCertificate(pemBlock.Bytes)
}

func TestNilInput(t *testing.T) {
	_, err := private.ParsePrivateKeyPEM(nil)
	if err == nil {
		t.Fatalf("Expected error for nil input in ParsePrivateKeyPEM, got nil")
	}
}
