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

// Package bpx509 is crypto/x509 for certificates with a key on a Brainpool
// curve (RFC 5639), which the standard library refuses: [ParseCertificate]
// and the curves brainpoolP256r1, brainpoolP384r1 and brainpoolP512r1.
//
// It works on public data alone and needs the standard library alone. It
// verifies nothing itself: a parsed certificate's key works with
// [ecdsa.VerifyASN1] and [x509.Certificate.CheckSignatureFrom]. What takes a
// private key is in go/brainpool.
package bpx509

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

// id-ecPublicKey (RFC 5480 §2.1.1) as the content bytes of its OID, and the
// OID it is swapped for, so that crypto/x509 sees an algorithm it does not
// know: 1.2.840.10045.2.2 is unassigned in the same arc and as long, so no
// offset moves.
var (
	ecPublicKey      = []byte{0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01}
	unknownPublicKey = []byte{0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x02}
)

// certificate is the part of a certificate up to its public key (RFC 5280
// §4.1). encoding/asn1 ignores what follows in a SEQUENCE.
type certificate struct {
	TBS struct {
		Version                                      int `asn1:"optional,explicit,default:0,tag:0"`
		Serial, Signature, Issuer, Validity, Subject asn1.RawValue
		PublicKey                                    struct {
			Algorithm struct {
				OID        asn1.RawValue
				Parameters asn1.RawValue `asn1:"optional"`
			}
			Point asn1.BitString
		}
	}
}

// ParseCertificate is [x509.ParseCertificate] that also takes a public key
// on brainpoolP256r1, P384r1 or P512r1.
//
// crypto/x509 parses every field of a certificate whose key algorithm it
// does not know and leaves PublicKey nil; it refuses only an EC key on a
// curve it does not have. So the algorithm's OID is swapped in a copy, the
// standard library parses the copy, and only the key is decoded here. The
// Raw fields are then those of der.
func ParseCertificate(der []byte) (*x509.Certificate, error) {
	var c certificate
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		return x509.ParseCertificate(der)
	}
	key := &c.TBS.PublicKey
	curve := curveFromParameters(key.Algorithm.Parameters.FullBytes)
	if curve == nil || !bytes.Equal(key.Algorithm.OID.Bytes, ecPublicKey) {
		return x509.ParseCertificate(der)
	}

	patched := bytes.Clone(der)
	copy(patched[offsetIn(der, key.Algorithm.OID.Bytes):], unknownPublicKey)
	cert, err := x509.ParseCertificate(patched)
	if err != nil {
		return nil, err
	}
	if cert.PublicKey, err = parsePoint(curve, key.Point.RightAlign()); err != nil {
		return nil, fmt.Errorf("brainpool: subject public key: %w", err)
	}
	cert.PublicKeyAlgorithm = x509.ECDSA

	// Signature checks and OCSP requests hash these, so they must be der's.
	for _, raw := range []*[]byte{
		&cert.Raw, &cert.RawTBSCertificate, &cert.RawSubjectPublicKeyInfo, &cert.RawSubject, &cert.RawIssuer,
	} {
		offset := offsetIn(patched, *raw)
		*raw = der[offset : offset+len(*raw)]
	}
	return cert, nil
}

// curveFromParameters returns the curve an EC key's parameters name (RFC 5639
// §4.1), or nil when they name none of the three.
func curveFromParameters(der []byte) elliptic.Curve {
	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(der, &oid); err != nil {
		return nil
	}
	switch oid.String() {
	case "1.3.36.3.3.2.8.1.1.7":
		return P256r1()
	case "1.3.36.3.3.2.8.1.1.11":
		return P384r1()
	case "1.3.36.3.3.2.8.1.1.13":
		return P512r1()
	}
	return nil
}

// offsetIn returns where sub starts in base, of which it must be a slice, as
// what encoding/asn1 and crypto/x509 return is of their input.
func offsetIn(base, sub []byte) int {
	return cap(base) - cap(sub)
}

// parsePoint decodes an uncompressed point (SEC 1 §2.3.4), the only encoding
// the Telematikinfrastruktur uses.
func parsePoint(curve elliptic.Curve, b []byte) (*ecdsa.PublicKey, error) {
	size := (curve.Params().BitSize + 7) / 8
	if len(b) != 1+2*size || b[0] != 4 {
		return nil, fmt.Errorf("not an uncompressed %s point", curve.Params().Name)
	}
	pub := &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(b[1 : 1+size]),
		Y:     new(big.Int).SetBytes(b[1+size:]),
	}
	if err := ValidatePublicKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// ValidatePublicKey returns an error unless pub is a point of its curve with
// both coordinates in [0, p-1], which also refuses the point at infinity
// (SEC 1 §3.2.2.1, BSI TR-03111 §3.2.1). ParseCertificate has checked the
// keys it returns; a key from another source passes here before any use.
func ValidatePublicKey(pub *ecdsa.PublicKey) error {
	if pub == nil || pub.Curve == nil || pub.X == nil || pub.Y == nil {
		return errors.New("brainpool: nil public key")
	}
	name, p := pub.Curve.Params().Name, pub.Curve.Params().P
	if pub.X.Sign() < 0 || pub.X.Cmp(p) >= 0 || pub.Y.Sign() < 0 || pub.Y.Cmp(p) >= 0 {
		return fmt.Errorf("brainpool: coordinate out of range for %s", name)
	}
	if !pub.IsOnCurve(pub.X, pub.Y) {
		return fmt.Errorf("brainpool: point is not on %s", name)
	}
	return nil
}
