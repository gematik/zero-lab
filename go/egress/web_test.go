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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json/v2"
	"slices"
	"testing"
	"time"
)

// TLSV-020, TLSV-021, TLSV-022, TLSV-023, TLSV-024, TLSV-040, TLSV-041, TLSV-042, TLSV-043 and TLSV-044:
// every web case of the corpus ends in the code it expects, with the case's root standing in for the system
// store and its OCSP answer and CRL as the network.
func TestTLSV040TheWebCasesAreJudgedAsTheCorpusSays(t *testing.T) {
	var manifest struct {
		Trust map[string]struct {
			Profile string   `json:"profile"`
			Roots   []string `json:"roots"`
		} `json:"trust"`
		Cases []struct {
			Name          string   `json:"name"`
			Trust         string   `json:"trust"`
			Chain         []string `json:"chain"`
			Host          string   `json:"host"`
			At            string   `json:"at"`
			StapledOCSP   *string  `json:"stapled_ocsp"`
			ResponderOCSP *string  `json:"responder_ocsp"`
			CRL           *string  `json:"crl"`
			Expect        string   `json:"expect"`
			Warnings      []string `json:"warnings"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(corpusFile(t, "manifest.json"), &manifest); err != nil {
		t.Fatal(err)
	}
	optional := func(name *string) []byte {
		if name == nil {
			return nil
		}
		return corpusFile(t, *name)
	}
	judged := 0
	for _, c := range manifest.Cases {
		trust := manifest.Trust[c.Trust]
		if trust.Profile != "web" {
			continue
		}
		judged++
		t.Run(c.Name, func(t *testing.T) {
			when, err := time.Parse(time.RFC3339, c.At)
			if err != nil {
				t.Fatal(err)
			}
			var roots []*x509.Certificate
			for _, der := range corpusChain(t, trust.Roots...) {
				root, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				roots = append(roots, root)
			}
			fetch := &network{ocsp: optional(c.ResponderOCSP), crl: optional(c.CRL)}
			verdict := NewWebCheck(roots).verify(t.Context(), corpusChain(t, c.Chain...), c.Host, optional(c.StapledOCSP), when, fetch)
			if string(verdict.Code) != c.Expect {
				t.Errorf("code %s, expected %s: %s", verdict.Code, c.Expect, verdict.Detail)
			}
			if !slices.Equal(verdict.Warnings, c.Warnings) {
				t.Errorf("warnings %q, expected %q", verdict.Warnings, c.Warnings)
			}
			// TLSV-050: an accepted verdict is reused unless it rests on no revocation status.
			restsOnStatus := verdict.Valid() && !slices.Contains(verdict.Warnings, WarningRevocationUnavailable)
			if restsOnStatus != verdict.ReusableUntil.After(when) {
				t.Errorf("reusable until %s, valid %v, warnings %q", verdict.ReusableUntil, verdict.Valid(), verdict.Warnings)
			}
		})
	}
	if judged < 20 {
		t.Fatalf("only %d web cases", judged)
	}
}

// TLSV-041: RSA from 3000 bits is admitted, 2048 to 2999 bits phased out, anything smaller refused;
// TLSV-042's CA floor is the same 2048.
func TestTLSV041RSABelow3000IsPhasedOutAndBelow2048Refused(t *testing.T) {
	for _, c := range []struct {
		key                   key
		admissible, phasedOut bool
	}{
		{key{bits: 1024}, false, false},
		{key{bits: 2047}, false, false},
		{key{bits: 2048}, true, true},
		{key{bits: 2999}, true, true},
		{key{bits: 3000}, true, false},
		{key{bits: 4096}, true, false},
		{key{curve: "P-256"}, true, false},
		{key{curve: "P-384"}, true, false},
		{key{curve: "P-521"}, false, false},
		{key{}, false, false},
	} {
		if c.key.admissible() != c.admissible || (c.key.admissible() && c.key.phasedOut()) != c.phasedOut {
			t.Errorf("%s: admissible %v, phased out %v", c.key, c.key.admissible(), c.key.phasedOut())
		}
	}
}

// TLSV-023: a path through a weak signature is not taken, though only a platform verifier builds one; with
// no other path, the server is refused. SHA-1 counts under each of its OIDs.
func TestTLSV023APathThroughAWeakSignatureIsNotTaken(t *testing.T) {
	p := newWebPKI(t)
	sha1CA := caTemplate(p.ca.cert.Subject.CommonName, p.now.Add(-time.Hour))
	sha1CA.SignatureAlgorithm = x509.ECDSAWithSHA1
	sha1 := issue(t, sha1CA, p.root, p.ca.key).cert
	strong := []*x509.Certificate{p.leaf.cert, p.ca.cert, p.root.cert}
	stapled := respond(t, p.good(), p.ca.cert, p.ca)
	for name, ca := range map[string]*x509.Certificate{
		"ECDSA with SHA-1":     sha1,
		"ISO SHA-1 with RSA":   relabelled(t, p.ca.cert, asn1.ObjectIdentifier{1, 3, 14, 3, 2, 29}, true),
		"DSA with SHA-1":       relabelled(t, p.ca.cert, asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 3}, false),
		"an unknown algorithm": relabelled(t, p.ca.cert, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 9}, false),
	} {
		weak := []*x509.Certificate{p.leaf.cert, ca, p.root.cert}
		if v := judgePaths(t.Context(), p.leaf.cert, [][]*x509.Certificate{weak}, "www.web.test", stapled, p.now, nil); v.Code != SignatureAlgorithmNotAllowed {
			t.Errorf("%s alone: %s %q", name, v.Code, v.Detail)
		}
		if v := judgePaths(t.Context(), p.leaf.cert, [][]*x509.Certificate{weak, strong}, "www.web.test", stapled, p.now, nil); v.Code != Valid {
			t.Errorf("%s beside a strong path: %s %q", name, v.Code, v.Detail)
		}
	}
}

// relabelled is cert with its signature algorithm, inner and outer, replaced by algorithm, with a NULL
// parameter as RSA's identifiers carry one; the signature no longer verifies, which judgePaths never asks.
func relabelled(t *testing.T, cert *x509.Certificate, algorithm asn1.ObjectIdentifier, null bool) *x509.Certificate {
	t.Helper()
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.Raw, &outer); err != nil {
		t.Fatal(err)
	}
	from, err := asn1.Marshal(outer.Algorithm)
	if err != nil {
		t.Fatal(err)
	}
	outer.Algorithm = pkix.AlgorithmIdentifier{Algorithm: algorithm}
	if null {
		outer.Algorithm.Parameters = asn1.NullRawValue
	}
	to, err := asn1.Marshal(outer.Algorithm)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(outer.TBS.Bytes, from) != 1 {
		t.Fatal("the inner signature algorithm is not there once")
	}
	outer.TBS = asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Replace(outer.TBS.Bytes, from, to, 1)}
	der, err := asn1.Marshal(outer)
	if err != nil {
		t.Fatal(err)
	}
	relabelled, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return relabelled
}

// TLSV-023 and TLSV-042: when crypto/x509 builds no path, the CA the server sent under its issuer's name is
// asked why: a signature that does not verify, under a key TLSV-042 refuses, by a CA that may not sign
// certificates, or with an algorithm that is insecure or unknown.
func TestTLSV023ALinkWhoseSignatureDoesNotHoldNamesWhy(t *testing.T) {
	p := newWebPKI(t)
	namesake := func(change func(*x509.Certificate), key ...crypto.Signer) []byte {
		template := caTemplate(p.ca.cert.Subject.CommonName, p.now.Add(-time.Hour))
		if change != nil {
			change(template)
		}
		return issue(t, template, p.root, key...).cert.Raw
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// relabel is an end entity whose signature algorithm OID, inner and outer, is replaced by one of the
	// same length; the signature no longer verifies, but the algorithm decides first.
	relabel := func(algorithm x509.SignatureAlgorithm, from, to []byte) []byte {
		template := serverTemplate("www.web.test", p.now.Add(-time.Hour))
		template.SignatureAlgorithm = algorithm
		der := issue(t, template, p.ca).cert.Raw
		if bytes.Count(der, from) != 2 {
			t.Fatalf("%s: the OID is not there twice", algorithm)
		}
		return bytes.ReplaceAll(der, from, to)
	}
	ecdsaSHA1 := []byte{0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01}
	dsaSHA1 := []byte{0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x03}
	ecdsaSHA256 := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02}
	// 1.2.840.10045.4.3.9: in ANSI X9.62's ecdsa-with-SHA2 arc, with no hash assigned.
	unassigned := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x09}
	noCertSign := func(ca *x509.Certificate) { ca.KeyUsage = x509.KeyUsageCRLSign }
	for name, c := range map[string]struct {
		chain  [][]byte
		expect Code
	}{
		"another key":          {[][]byte{p.leaf.cert.Raw, namesake(nil)}, SignatureInvalid},
		"a P-521 key":          {[][]byte{p.leaf.cert.Raw, namesake(nil, p521)}, KeyNotAdmissible},
		"no keyCertSign":       {[][]byte{p.leaf.cert.Raw, namesake(noCertSign, p.ca.key)}, Invalid},
		"DSA with SHA-1":       {[][]byte{relabel(x509.ECDSAWithSHA1, ecdsaSHA1, dsaSHA1), p.ca.cert.Raw}, SignatureAlgorithmNotAllowed},
		"an unknown algorithm": {[][]byte{relabel(x509.ECDSAWithSHA256, ecdsaSHA256, unassigned), p.ca.cert.Raw}, SignatureAlgorithmNotAllowed},
	} {
		if v := p.check().verify(t.Context(), c.chain, "www.web.test", nil, p.now, nil); v.Code != c.expect {
			t.Errorf("%s: %s %q, expected %s", name, v.Code, v.Detail, c.expect)
		}
	}
}
