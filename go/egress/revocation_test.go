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
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TLSV-044: an OCSP response counts only when its CertID names the server's issuer, not only its serial. A
// responder authorised for the issuer that answers about another issuer's certificate with the same serial
// gives no status (RFC 6960 §4.1.1).
func TestTLSV044AnOCSPResponseCountsOnlyForTheIssuersCertID(t *testing.T) {
	p := newWebPKI(t)
	other := issue(t, caTemplate("TLSV Other CA TEST-ONLY", p.now.Add(-time.Hour)), p.root)
	if v := p.judge(t, respond(t, p.good(), p.ca.cert, p.ca)); !hasStatus(v) {
		t.Fatalf("the issuer's CertID: %s %q %q", v.Code, v.Detail, v.Warnings)
	}
	if v := p.judge(t, respond(t, p.good(), other.cert, p.ca)); !noStatus(v) {
		t.Fatalf("another issuer's CertID: %s %q %q", v.Code, v.Detail, v.Warnings)
	}
}

// TLSV-044 and TLSV-051: a response without nextUpdate counts within the web profile's 24 hours of its
// thisUpdate, and its verdict is reused no longer; an older one gives no status, so a "good" from before a
// revocation cannot be stapled for ever.
func TestTLSV044AnOCSPResponseWithoutNextUpdateCountsForADay(t *testing.T) {
	p := newWebPKI(t)
	response := p.good()
	response.ThisUpdate, response.NextUpdate = p.now.Add(-time.Hour), time.Time{}
	v := p.judge(t, respond(t, response, p.ca.cert, p.ca))
	if !hasStatus(v) {
		t.Fatalf("an hour old: %s %q %q", v.Code, v.Detail, v.Warnings)
	}
	if want := response.ThisUpdate.Add(maxStatusReuse); !v.ReusableUntil.Equal(want) {
		t.Fatalf("reusable until %v, want %v", v.ReusableUntil, want)
	}
	response.ThisUpdate = p.now.Add(-maxStatusReuse - time.Second)
	if v := p.judge(t, respond(t, response, p.ca.cert, p.ca)); !noStatus(v) {
		t.Fatalf("a day old: %s %q %q", v.Code, v.Detail, v.Warnings)
	}
}

// TLSV-044 and TLSV-042: a delegated responder's key is held to the CAs' floor, so a response an RSA-1024
// delegate signed gives no status; a P-256 delegate's counts.
func TestTLSV044ADelegatesKeyMeetsTLSV042(t *testing.T) {
	p := newWebPKI(t)
	delegate := func() *x509.Certificate {
		template := serverTemplate("TLSV Web OCSP TEST-ONLY", p.now.Add(-time.Hour))
		template.DNSNames = nil
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
		return template
	}
	if v := p.judge(t, respond(t, p.good(), p.ca.cert, issue(t, delegate(), p.ca))); !hasStatus(v) {
		t.Fatalf("a P-256 delegate: %s %q %q", v.Code, v.Detail, v.Warnings)
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: the weak delegate key the rule refuses
	if err != nil {
		t.Fatal(err)
	}
	if v := p.judge(t, respond(t, p.good(), p.ca.cert, issue(t, delegate(), p.ca, weak))); !noStatus(v) {
		t.Fatalf("an RSA-1024 delegate: %s %q %q", v.Code, v.Detail, v.Warnings)
	}
}

// TLSV-044: a certHash extension, which a responder of the TI adds, must name the server's certificate where
// one is present; a response whose certHash names another gives no status.
func TestTLSV044ACertHashWherePresentNamesTheCertificate(t *testing.T) {
	p := newWebPKI(t)
	certHash := func(der []byte) pkix.Extension {
		sum := sha256.Sum256(der)
		value, err := asn1.Marshal(struct {
			Algorithm pkix.AlgorithmIdentifier
			Hash      []byte
		}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}}, sum[:]})
		if err != nil {
			t.Fatal(err)
		}
		return pkix.Extension{Id: oidCertHash, Value: value}
	}
	response := p.good()
	response.ExtraExtensions = []pkix.Extension{certHash(p.leaf.cert.Raw)}
	if v := p.judge(t, respond(t, response, p.ca.cert, p.ca)); !hasStatus(v) {
		t.Fatalf("the certificate's hash: %s %q %q", v.Code, v.Detail, v.Warnings)
	}
	response.ExtraExtensions = []pkix.Extension{certHash(p.ca.cert.Raw)}
	if v := p.judge(t, respond(t, response, p.ca.cert, p.ca)); !noStatus(v) {
		t.Fatalf("another certificate's hash: %s %q %q", v.Code, v.Detail, v.Warnings)
	}
}

// TLSV-044: a CRL counts when the issuer signed it, the reference time lies in its window, and it covers the
// end entity's distribution point; otherwise it gives no status, and nothing is refused or accepted on it.
func TestTLSV044ACRLCountsOnlyWhenItHoldsForTheCertificate(t *testing.T) {
	const crlURL = "http://crl.web.test/ca.crl"
	p := newWebPKI(t, func(server *x509.Certificate) { server.CRLDistributionPoints = []string{crlURL} })
	now, day := p.now, 24*time.Hour

	crl := func(signer *issued, thisUpdate, nextUpdate time.Time, revoked bool, extensions ...pkix.Extension) []byte {
		list := &x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: thisUpdate, NextUpdate: nextUpdate, ExtraExtensions: extensions,
		}
		if revoked {
			list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: p.leaf.cert.SerialNumber, RevocationTime: thisUpdate}}
		}
		der, err := x509.CreateRevocationList(rand.Reader, list, signer.cert, signer.key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	critical := func(id asn1.ObjectIdentifier, value any) pkix.Extension {
		der, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return pkix.Extension{Id: id, Critical: true, Value: der}
	}
	// idp is an issuingDistributionPoint naming url, if any, with its flags.
	type idpName struct {
		FullName []asn1.RawValue `asn1:"optional,tag:0"`
	}
	type idpFlags struct {
		DistributionPoint idpName `asn1:"optional,tag:0"`
		OnlyUser          bool    `asn1:"optional,tag:1"`
		OnlyCA            bool    `asn1:"optional,tag:2"`
		Indirect          bool    `asn1:"optional,tag:4"`
	}
	idp := func(url string, flags idpFlags) pkix.Extension {
		if url != "" {
			flags.DistributionPoint.FullName = []asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(url)}}
		}
		return critical(oidIssuingDistributionPoint, flags)
	}
	for name, tc := range map[string]struct {
		der          []byte
		counts, gone bool
	}{
		"good":                          {crl(p.ca, now, now.Add(day), false), true, false},
		"revoked":                       {crl(p.ca, now, now.Add(day), true), true, true},
		"its distribution point":        {crl(p.ca, now, now.Add(day), true, idp(crlURL, idpFlags{OnlyUser: true})), true, true},
		"another distribution point":    {crl(p.ca, now, now.Add(day), true, idp("http://crl.web.test/other.crl", idpFlags{})), false, false},
		"CA certificates only":          {crl(p.ca, now, now.Add(day), true, idp("", idpFlags{OnlyCA: true})), false, false},
		"indirect":                      {crl(p.ca, now, now.Add(day), true, idp("", idpFlags{Indirect: true})), false, false},
		"an unknown critical extension": {crl(p.ca, now, now.Add(day), true, critical(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, asn1.NullRawValue)), false, false},
		"a delta CRL":                   {crl(p.ca, now, now.Add(day), true, critical(asn1.ObjectIdentifier{2, 5, 29, 27}, 1)), false, false},
		"past its nextUpdate":           {crl(p.ca, now.Add(-2*day), now, true), false, false},
		"not yet issued":                {crl(p.ca, now.Add(time.Minute), now.Add(day), true), false, false},
		"signed by the root":            {crl(p.root, now, now.Add(day), true), false, false},
		"no CRL at all":                 {[]byte("not a CRL"), false, false},
	} {
		s, counts := crlStatus(tc.der, crlURL, p.leaf.cert, p.ca.cert, now)
		if counts != tc.counts || s.revoked != tc.gone {
			t.Errorf("%s: counts %v revoked %v, expected %v %v", name, counts, s.revoked, tc.counts, tc.gone)
		}
		if counts && !s.nextUpdate.Equal(now.Add(day)) {
			t.Errorf("%s: nextUpdate %s", name, s.nextUpdate)
		}
	}

	// The CRL's nextUpdate bounds the reuse of the verdict it gave (TLSV-050).
	verdict := revocation(t.Context(), p.leaf.cert, p.ca.cert, nil, now, &network{crl: crl(p.ca, now, now.Add(time.Hour), false)})
	if !verdict.Valid() || !verdict.ReusableUntil.Equal(now.Add(time.Hour)) {
		t.Fatalf("%s until %s", verdict.Code, verdict.ReusableUntil)
	}
}

// TLSV-044: the host's HTTP reaches responders and CRL hosts with the OCSP media types, follows only http
// and https, and gives up on an answer larger than its limit or other than 200.
func TestTLSV044TheHTTPFetcherBoundsWhatItReads(t *testing.T) {
	server, _ := plainServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ocsp":
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/ocsp-request" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte("answer"))
		case "/big":
			_, _ = w.Write([]byte(strings.Repeat("x", 100)))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	fetch := &httpFetcher{client: server.Client(), maxOCSP: maxOCSPBytes, maxCRL: 99}

	if body, err := fetch.OCSP(t.Context(), server.URL+"/ocsp", []byte("request")); err != nil || string(body) != "answer" {
		t.Fatalf("OCSP: %q, %v", body, err)
	}
	for name, try := range map[string]func() ([]byte, error){
		"over the limit": func() ([]byte, error) { return fetch.CRL(t.Context(), server.URL+"/big") },
		"not found":      func() ([]byte, error) { return fetch.CRL(t.Context(), server.URL+"/none") },
		"ldap":           func() ([]byte, error) { return fetch.CRL(t.Context(), "ldap://crl.web.test/cn=CA") },
		"no client":      func() ([]byte, error) { return NewHTTPFetcher(nil).CRL(t.Context(), server.URL+"/big") },
	} {
		if _, err := try(); err == nil {
			t.Errorf("%s: answered", name)
		}
	}
	fetch.maxCRL = 100
	if body, err := fetch.CRL(t.Context(), server.URL+"/big"); err != nil || len(body) != 100 {
		t.Fatalf("at the limit: %d bytes, %v", len(body), err)
	}
}
