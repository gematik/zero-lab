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

package brainpool

import (
	"crypto/elliptic"
	"encoding/asn1"

	"github.com/gematik/zero-lab/go/bpx509"
)

// curves is the one place a Brainpool curve is identified: by the name in
// its CurveParams, by the OID X.509 uses for it (RFC 5639 §4.1), and by
// whether its secret-scalar operations have a constant-time implementation.
// Only brainpoolP256r1 has one — it is the curve gematik issues software-held
// keys on; the others occur in certificates only.
var curves = []struct {
	name         string
	oid          asn1.ObjectIdentifier
	curve        func() elliptic.Curve
	constantTime bool
}{
	{"brainpoolP256r1", asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}, P256r1, true},
	{"brainpoolP384r1", asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 11}, P384r1, false},
	{"brainpoolP512r1", asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 13}, P512r1, false},
}

func curveFromOID(oid asn1.ObjectIdentifier) (elliptic.Curve, bool) {
	for _, c := range curves {
		if c.oid.Equal(oid) {
			return c.curve(), true
		}
	}
	return nil, false
}

func oidForCurve(curve elliptic.Curve) (asn1.ObjectIdentifier, bool) {
	for _, c := range curves {
		if c.name == curve.Params().Name {
			return c.oid, true
		}
	}
	return nil, false
}

func isBrainpoolCurve(curve elliptic.Curve) bool {
	_, ok := oidForCurve(curve)
	return ok
}

// hasConstantTimeCore reports whether curve's secret-scalar operations run in
// internal/bp256 rather than on the generic big.Int path.
func hasConstantTimeCore(curve elliptic.Curve) bool {
	for _, c := range curves {
		if c.name == curve.Params().Name {
			return c.constantTime
		}
	}
	return false
}

// P256r1 returns brainpoolP256r1 (RFC 5639 §3.4), the curve of bpx509.
func P256r1() elliptic.Curve { return bpx509.P256r1() }

// P384r1 returns brainpoolP384r1 (RFC 5639 §3.6), the curve of bpx509.
func P384r1() elliptic.Curve { return bpx509.P384r1() }

// P512r1 returns brainpoolP512r1 (RFC 5639 §3.7), the curve of bpx509.
func P512r1() elliptic.Curve { return bpx509.P512r1() }
