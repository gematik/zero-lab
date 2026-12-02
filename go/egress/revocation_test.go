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
	"crypto/x509"
	"math/big"
	"slices"
	"testing"
	"time"
)

// webPKI is a root, a CA and a server certificate for www.web.test, valid since an hour before now.
type webPKI struct {
	now            time.Time
	root, ca, leaf *issued
}

func newWebPKI(t *testing.T) webPKI {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	root := issue(t, caTemplate("TLSV Web Root TEST-ONLY", now.Add(-time.Hour)), nil)
	ca := issue(t, caTemplate("TLSV Web CA TEST-ONLY", now.Add(-time.Hour)), root)
	return webPKI{now: now, root: root, ca: ca, leaf: issue(t, serverTemplate("www.web.test", now.Add(-time.Hour)), ca)}
}

// judge is the verdict on the server with stapled as its only source of status.
func (p webPKI) judge(t *testing.T, stapled []byte) Verdict {
	t.Helper()
	chain := [][]byte{p.leaf.cert.Raw, p.ca.cert.Raw}
	return NewWebCheck([]*x509.Certificate{p.root.cert}).Verify(t.Context(), chain, "www.web.test", stapled, p.now, Offline{})
}

func hasStatus(v Verdict) bool { return v.Valid() && len(v.Warnings) == 0 }

func noStatus(v Verdict) bool {
	return v.Valid() && slices.Equal(v.Warnings, []string{WarningRevocationUnavailable})
}

// TLSV-044: an OCSP response counts only when its CertID names the server's issuer, not only its serial. A
// responder authorised for the issuer that answers about another issuer's certificate with the same serial
// gives no status (RFC 6960 §4.1.1).
func TestTLSV044AnOCSPResponseCountsOnlyForTheIssuersCertID(t *testing.T) {
	p := newWebPKI(t)
	other := issue(t, caTemplate("TLSV Other CA TEST-ONLY", p.now.Add(-time.Hour)), p.root)
	next := p.now.Add(time.Hour)
	spec := ocspSpec{cert: p.leaf.cert, named: p.ca.cert, signer: p.ca, produced: p.now.Add(-time.Minute), next: &next}
	if v := p.judge(t, buildOCSP(t, spec)); !hasStatus(v) {
		t.Fatalf("the issuer's CertID: %s %q %q", v.Code, v.Detail, v.Warnings)
	}
	spec.named = other.cert
	if v := p.judge(t, buildOCSP(t, spec)); !noStatus(v) {
		t.Fatalf("another issuer's CertID: %s %q %q", v.Code, v.Detail, v.Warnings)
	}
}

// TLSV-044 and TLSV-051: a response without nextUpdate counts within the web profile's 24 hours of its
// thisUpdate, and its verdict is reused no longer; an older one gives no status, so a "good" from before a
// revocation cannot be stapled for ever.
func TestTLSV044AnOCSPResponseWithoutNextUpdateCountsForADay(t *testing.T) {
	p := newWebPKI(t)
	fresh := p.now.Add(-time.Hour)
	v := p.judge(t, buildOCSP(t, ocspSpec{cert: p.leaf.cert, named: p.ca.cert, signer: p.ca, produced: fresh}))
	if !hasStatus(v) {
		t.Fatalf("an hour old: %s %q %q", v.Code, v.Detail, v.Warnings)
	}
	if !v.ReusableUntil.Equal(fresh.Add(MaxStatusReuse)) {
		t.Fatalf("reusable until %v, want %v", v.ReusableUntil, fresh.Add(MaxStatusReuse))
	}
	old := p.now.Add(-MaxStatusReuse - time.Second)
	if v := p.judge(t, buildOCSP(t, ocspSpec{cert: p.leaf.cert, named: p.ca.cert, signer: p.ca, produced: old})); !noStatus(v) {
		t.Fatalf("a day old: %s %q %q", v.Code, v.Detail, v.Warnings)
	}
}

// TLSV-044 and TLSV-042: a delegated responder's key is held to the CAs' floor, so a response an RSA-1024
// delegate signed gives no status; a P-256 delegate's counts.
func TestTLSV044ADelegatesKeyMeetsTLSV042(t *testing.T) {
	p := newWebPKI(t)
	next := p.now.Add(time.Hour)
	delegate := func() *x509.Certificate {
		template := serverTemplate("TLSV Web OCSP TEST-ONLY", p.now.Add(-time.Hour))
		template.DNSNames = nil
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
		return template
	}
	good := issue(t, delegate(), p.ca)
	spec := ocspSpec{cert: p.leaf.cert, named: p.ca.cert, signer: good, produced: p.now.Add(-time.Minute), next: &next}
	if v := p.judge(t, buildOCSP(t, spec)); !hasStatus(v) {
		t.Fatalf("a P-256 delegate: %s %q %q", v.Code, v.Detail, v.Warnings)
	}

	weak, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: the weak delegate key the rule refuses
	if err != nil {
		t.Fatal(err)
	}
	template := delegate()
	template.SerialNumber = big.NewInt(1024)
	der, err := x509.CreateCertificate(rand.Reader, template, p.ca.cert, &weak.PublicKey, p.ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	spec.signer, spec.rsa = &issued{cert: cert}, weak
	if v := p.judge(t, buildOCSP(t, spec)); !noStatus(v) {
		t.Fatalf("an RSA-1024 delegate: %s %q %q", v.Code, v.Detail, v.Warnings)
	}
}
