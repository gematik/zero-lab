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
	"bytes"
	"context"
	"crypto"
	_ "crypto/sha256" // the SHA-2 of hashes; golang.org/x/crypto/ocsp links SHA-1
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"time"

	"golang.org/x/crypto/ocsp"
)

// maxStatusReuse is how long the web profile reuses a revocation status at most (TLSV-051).
const maxStatusReuse = 24 * time.Hour

// responderClockTolerance is the skew allowed between a delegated responder's validity and our clock.
const responderClockTolerance = 37500 * time.Millisecond

var oidCertHash = asn1.ObjectIdentifier{1, 3, 36, 8, 3, 13}

// status is what a source says about the end entity, and until when it says so.
type status struct {
	revoked    bool
	nextUpdate time.Time
}

// revocation is TLSV-044: the stapled OCSP response, the responder, the CRL, in that order; the first
// status decides, and without one the server is accepted with [WarningRevocationUnavailable].
func revocation(ctx context.Context, leaf, issuer *x509.Certificate, stapled []byte, now time.Time, fetch Fetcher) Verdict {
	decided := func(s status, source string) Verdict {
		if s.revoked {
			return refuse(Revoked, "revoked ("+source+")")
		}
		// TLSV-050 and TLSV-051: reusable until the earliest of notAfter, nextUpdate and the window.
		until := now.Add(maxStatusReuse)
		if leaf.NotAfter.Before(until) {
			until = leaf.NotAfter
		}
		if s.nextUpdate.Before(until) {
			until = s.nextUpdate
		}
		return Verdict{Code: Valid, Detail: "valid", ReusableUntil: until}
	}
	if s, ok := ocspStatus(stapled, leaf, issuer, now); ok {
		return decided(s, "OCSP")
	}
	if fetch != nil {
		// RFC 5019's SHA-1 CertID, without a nonce: what public responders answer from their caches.
		if request, err := ocsp.CreateRequest(leaf, issuer, &ocsp.RequestOptions{Hash: crypto.SHA1}); err == nil {
			for _, url := range leaf.OCSPServer {
				if der, err := fetch.OCSP(ctx, url, request); err == nil {
					if s, ok := ocspStatus(der, leaf, issuer, now); ok {
						return decided(s, "OCSP")
					}
				}
			}
		}
		for _, url := range leaf.CRLDistributionPoints {
			if der, err := fetch.CRL(ctx, url); err == nil {
				if s, ok := crlStatus(der, url, leaf, issuer, now); ok {
					return decided(s, "CRL")
				}
			}
		}
	}
	// TLSV-044's deviation: accepted without a status. It rests on none, so it is not reused (TLSV-050)
	// and the next connection asks the sources again.
	return Verdict{
		Code:     Valid,
		Detail:   "valid without a revocation status: no source gave one",
		Warnings: []string{WarningRevocationUnavailable},
	}
}

// ocspStatus is what the DER OCSP response says about leaf (TLSV-044). It counts (ok) only when it says good
// or revoked; when its CertID names leaf under issuer (serial, and issuer name and key hashed with the
// algorithm the CertID names); when the issuer signed it, or a responder the issuer certified directly for
// OCSP signing that is valid now (RFC 6960 §4.2.2.2) and whose key TLSV-042 admits, with an algorithm a web
// path may carry (TLSV-023); when now lies in [thisUpdate, nextUpdate], or for a response without nextUpdate
// within [maxStatusReuse] of thisUpdate, which then stands for its nextUpdate; and when a certHash extension,
// where present, names leaf. golang.org/x/crypto/ocsp parses the response and finds leaf's serial; the issuer
// hashes, the responder's authorization and the signature are checked here, as the package compares serials
// only, admits SHA-1 signatures and asks nothing of a delegate but the issuer's signature.
func ocspStatus(der []byte, leaf, issuer *x509.Certificate, now time.Time) (status, bool) {
	response, err := ocsp.ParseResponseForCert(der, leaf, nil)
	if err != nil || response.Status == ocsp.Unknown || !certIDNamesIssuer(response.TBSResponseData, leaf, issuer) {
		return status{}, false
	}
	signer := issuer
	if delegate := response.Certificate; delegate != nil && !sameEntity(delegate, issuer) {
		if !authorizedDelegate(delegate, issuer, now) || !keyOf(delegate).admissible() {
			return status{}, false
		}
		signer = delegate
	}
	if !slices.Contains(statusSignatures, response.SignatureAlgorithm) ||
		signer.CheckSignature(response.SignatureAlgorithm, response.TBSResponseData, response.Signature) != nil {
		return status{}, false
	}
	at := now.Truncate(time.Second)
	nextUpdate := response.NextUpdate
	if nextUpdate.IsZero() {
		// RFC 6960 lets a responder leave nextUpdate out when newer information is always available; such a
		// response would otherwise count at any age, an old "good" from before a revocation among them.
		nextUpdate = response.ThisUpdate.Add(maxStatusReuse)
	}
	if response.ThisUpdate.After(at) || nextUpdate.Before(at) || !certHashMatches(response, leaf) {
		return status{}, false
	}
	return status{revoked: response.Status == ocsp.Revoked, nextUpdate: nextUpdate}, true
}

// certIDNamesIssuer says whether the SingleResponse that golang.org/x/crypto/ocsp picked for leaf, the first
// with leaf's serial, names issuer: its issuerNameHash and issuerKeyHash are the hashes of issuer's name and
// key under the CertID's algorithm (RFC 6960 §4.1.1). The package compares the serial only and exposes neither
// hash, so tbs, the signed ResponseData, is read again; a serial is unique per issuer only.
func certIDNamesIssuer(tbs []byte, leaf, issuer *x509.Certificate) bool {
	var data responseData
	if rest, err := asn1.Unmarshal(tbs, &data); err != nil || len(rest) > 0 {
		return false
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if rest, err := asn1.Unmarshal(issuer.RawSubjectPublicKeyInfo, &spki); err != nil || len(rest) > 0 {
		return false
	}
	for _, single := range data.Responses {
		id := single.CertID
		if id.Serial == nil || id.Serial.Cmp(leaf.SerialNumber) != 0 {
			continue
		}
		hash, known := hashes[id.HashAlgorithm.Algorithm.String()]
		return known && bytes.Equal(digest(hash, issuer.RawSubject), id.NameHash) &&
			bytes.Equal(digest(hash, spki.Key.Bytes), id.KeyHash)
	}
	return false
}

// hashes are the hash algorithms a response may name: RFC 5019's SHA-1, which the requests here use for the
// CertID, and SHA-2. A CertID hash only names the issuer; the signature carries the security.
var hashes = map[string]crypto.Hash{
	"1.3.14.3.2.26":          crypto.SHA1,
	"2.16.840.1.101.3.4.2.1": crypto.SHA256,
	"2.16.840.1.101.3.4.2.2": crypto.SHA384,
	"2.16.840.1.101.3.4.2.3": crypto.SHA512,
}

func digest(hash crypto.Hash, data []byte) []byte {
	h := hash.New()
	h.Write(data)
	return h.Sum(nil)
}

// responseData is RFC 6960's ResponseData, as far as certIDNamesIssuer reads it.
type responseData struct {
	Version     int `asn1:"optional,explicit,tag:0,default:0"`
	ResponderID asn1.RawValue
	ProducedAt  asn1.RawValue
	Responses   []struct {
		CertID struct {
			HashAlgorithm pkix.AlgorithmIdentifier
			NameHash      []byte
			KeyHash       []byte
			Serial        *big.Int
		}
		CertStatus asn1.RawValue
		ThisUpdate asn1.RawValue
		NextUpdate asn1.RawValue `asn1:"optional,explicit,tag:0"`
		Extensions asn1.RawValue `asn1:"optional,explicit,tag:1"`
	}
	Extensions asn1.RawValue `asn1:"optional,explicit,tag:1"`
}

// sameEntity says whether cert is issuer itself: the same name and key.
func sameEntity(cert, issuer *x509.Certificate) bool {
	return bytes.Equal(cert.RawSubject, issuer.RawSubject) && bytes.Equal(cert.RawSubjectPublicKeyInfo, issuer.RawSubjectPublicKeyInfo)
}

// authorizedDelegate is RFC 6960 §4.2.2.2: certified by issuer itself, for id-kp-OCSPSigning, and valid now.
func authorizedDelegate(delegate, issuer *x509.Certificate, now time.Time) bool {
	return bytes.Equal(delegate.RawIssuer, issuer.RawSubject) && delegate.CheckSignatureFrom(issuer) == nil &&
		slices.Contains(delegate.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) &&
		!now.Add(responderClockTolerance).Before(delegate.NotBefore) && !now.Add(-responderClockTolerance).After(delegate.NotAfter)
}

// certHashMatches checks the TI's certHash extension where a responder adds one; the web profile does not
// require it, but one present must name leaf, by a SHA-2 hash.
func certHashMatches(response *ocsp.Response, leaf *x509.Certificate) bool {
	for _, extension := range response.Extensions {
		if !extension.Id.Equal(oidCertHash) {
			continue
		}
		var value struct {
			Algorithm pkix.AlgorithmIdentifier
			Hash      []byte
		}
		if rest, err := asn1.Unmarshal(extension.Value, &value); err != nil || len(rest) > 0 {
			return false
		}
		hash, known := hashes[value.Algorithm.Algorithm.String()]
		return known && hash != crypto.SHA1 && bytes.Equal(digest(hash, leaf.Raw), value.Hash)
	}
	return true
}
