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
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"

	"github.com/gematik/zero-lab/go/bpx509"
)

var oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}

// ParseCertificatePEM parses the first PEM block of pemBytes as a certificate.
func ParseCertificatePEM(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("brainpool: no PEM block found")
	}
	return ParseCertificate(block.Bytes)
}

// ParseCertificate is [bpx509.ParseCertificate]: it parses a DER certificate and accepts the Brainpool
// public keys that crypto/x509 refuses.
func ParseCertificate(der []byte) (*x509.Certificate, error) {
	return bpx509.ParseCertificate(der)
}

// ValidatePublicKey is [bpx509.ValidatePublicKey]: it returns an error unless pub is a valid point of
// its curve. Keys that arrive from the network — certificates, JWKs, ECDH peers — go through this
// before any arithmetic touches them.
func ValidatePublicKey(pub *ecdsa.PublicKey) error {
	return bpx509.ValidatePublicKey(pub)
}

// MarshalPKIXPublicKey is x509.MarshalPKIXPublicKey with Brainpool support:
// the standard library cannot name these curves in an AlgorithmIdentifier.
func MarshalPKIXPublicKey(pub any) ([]byte, error) {
	pk, ok := pub.(*ecdsa.PublicKey)
	if !ok || !isBrainpoolCurve(pk.Curve) {
		return x509.MarshalPKIXPublicKey(pub)
	}
	curveOID, ok := oidForCurve(pk.Curve)
	if !ok {
		return nil, errors.New("brainpool: unsupported curve")
	}
	size := (pk.Curve.Params().BitSize + 7) / 8
	point := make([]byte, 1+2*size)
	point[0] = 4
	pk.X.FillBytes(point[1 : 1+size])
	pk.Y.FillBytes(point[1+size:])
	return asn1.Marshal(struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.ObjectIdentifier
		}
		PublicKey asn1.BitString
	}{
		Algorithm: struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.ObjectIdentifier
		}{oidECPublicKey, curveOID},
		PublicKey: asn1.BitString{Bytes: point, BitLength: len(point) * 8},
	})
}
