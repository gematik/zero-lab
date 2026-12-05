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
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func corpusConfig(t *testing.T) *tls.Config {
	t.Helper()
	return NewWebVerifier(corpusCheck(t), nil, Options{}).ClientConfig()
}

// TLSV-010, TLSV-011 and TLSV-012: the web configuration offers the versions, TLS 1.2 suites and groups
// of handshake.json; TLS 1.3's suites, which crypto/tls fixes, include those it lists, and the one it does
// not list is refused once negotiated.
func TestTLSV011TheConfigurationOffersWhatHandshakeJSONLists(t *testing.T) {
	var file struct {
		Web struct {
			Versions     []string `json:"versions"`
			CipherSuites []string `json:"cipher_suites"`
			Groups       []string `json:"groups"`
		} `json:"web"`
	}
	if err := json.Unmarshal(corpusFile(t, "handshake.json"), &file); err != nil {
		t.Fatal(err)
	}
	spec, config := file.Web, corpusConfig(t)
	if !slices.Equal(spec.Versions, []string{"TLSv1.3", "TLSv1.2"}) ||
		config.MinVersion != tls.VersionTLS12 || config.MaxVersion != tls.VersionTLS13 {
		t.Errorf("versions %#04x to %#04x, the spec %q", config.MinVersion, config.MaxVersion, spec.Versions)
	}

	names := func(ids []uint16) []string {
		names := make([]string, len(ids))
		for i, id := range ids {
			names[i] = tls.CipherSuiteName(id)
		}
		slices.Sort(names)
		return names
	}
	var tls12, tls13 []string
	for _, name := range spec.CipherSuites {
		if strings.HasPrefix(name, "TLS_ECDHE_") {
			tls12 = append(tls12, name)
		} else {
			tls13 = append(tls13, name)
		}
	}
	slices.Sort(tls12)
	slices.Sort(tls13)
	if got := names(config.CipherSuites); !slices.Equal(got, tls12) {
		t.Errorf("TLS 1.2 suites %q, the spec %q", got, tls12)
	}
	if got := names(tls13Suites); !slices.Equal(got, tls13) {
		t.Errorf("accepted TLS 1.3 suites %q, the spec %q", got, tls13)
	}

	groupIDs := map[string]tls.CurveID{"secp256r1": tls.CurveP256, "secp384r1": tls.CurveP384}
	var groups []tls.CurveID
	for _, name := range spec.Groups {
		id, ok := groupIDs[name]
		if !ok {
			t.Fatalf("group %s is not in this table", name)
		}
		groups = append(groups, id)
	}
	if !slices.Equal(config.CurvePreferences, groups) {
		t.Errorf("groups %v, the spec %q", config.CurvePreferences, spec.Groups)
	}
	if config.Renegotiation != tls.RenegotiateNever || config.ClientSessionCache != nil {
		t.Errorf("renegotiation %v, session cache %v", config.Renegotiation, config.ClientSessionCache)
	}
}

// TLSV-010 and TLSV-011: what crypto/tls offers beyond the spec is refused when a server chooses it.
func TestTLSV011WhatTheSpecDoesNotListIsRefusedWhenNegotiated(t *testing.T) {
	for name, cs := range map[string]tls.ConnectionState{
		"ChaCha20-Poly1305": {Version: tls.VersionTLS13, CipherSuite: tls.TLS_CHACHA20_POLY1305_SHA256},
		"CBC in TLS 1.2":    {Version: tls.VersionTLS12, CipherSuite: tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA},
		"TLS 1.1":           {Version: tls.VersionTLS11, CipherSuite: tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
	} {
		if outsideProfile(cs) == "" {
			t.Errorf("%s is accepted", name)
		}
		cs.ServerName = "www.web.test"
		err := corpusConfig(t).VerifyConnection(cs)
		if refused, ok := errors.AsType[*refusedError](err); !ok || refused.verdict.Code != Invalid {
			t.Errorf("%s: %v", name, err)
		}
	}
	for version, suites := range map[uint16][]uint16{tls.VersionTLS12: cipherSuites, tls.VersionTLS13: tls13Suites} {
		for _, suite := range suites {
			if detail := outsideProfile(tls.ConnectionState{Version: version, CipherSuite: suite}); detail != "" {
				t.Errorf("%s: %s", tls.CipherSuiteName(suite), detail)
			}
		}
	}
}

// TLSV-002: the web configuration keeps crypto/tls's verification and adds its own; every refusal ends the
// handshake with an error carrying the spec's code.
func TestTLSV002EveryConfigurationVerifies(t *testing.T) {
	config := corpusConfig(t)
	if config.InsecureSkipVerify || config.RootCAs == nil || config.VerifyConnection == nil {
		t.Error("the web configuration does not verify")
	}
	if unrooted := NewWebVerifier(nil, nil, Options{}).ClientConfig(); unrooted.RootCAs == nil {
		t.Error("a verifier without a check falls back to the system's roots")
	}
	state := tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256, ServerName: "www.web.test"}
	err := config.VerifyConnection(state)
	if refused, ok := errors.AsType[*refusedError](err); !ok || refused.verdict.Code != ChainIncomplete {
		t.Errorf("no certificate, %v", err)
	}
	state.ServerName = ""
	err = config.VerifyConnection(state)
	if refused, ok := errors.AsType[*refusedError](err); !ok || refused.verdict.Code != NameMismatch {
		t.Errorf("no server name, %v", err)
	}
}

// TLSV-002: no option skips a rule, and crypto/tls's own verification is switched off nowhere in this package.
func TestTLSV002NoConfigurationLeavesVerificationOut(t *testing.T) {
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range sources {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		body, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(body)) {
			if strings.Contains(line, "InsecureSkipVerify") && !strings.HasPrefix(strings.TrimSpace(line), "//") {
				t.Errorf("%s: %s", name, strings.TrimSpace(line))
			}
		}
	}
}

// TLSV-040 to 044 over a real handshake: a server with a P-256 chain under the test's root and a stapled
// OCSP response is accepted by the web configuration, as net/http uses it.
func TestTLSV040AWebServerIsAcceptedOverAHandshake(t *testing.T) {
	p := newWebPKI(t)
	server := serve(t, []*issued{p.leaf, p.ca}, respond(t, p.good(), p.ca.cert, p.ca))
	verifier := NewWebVerifier(p.check(), nil, Options{})
	if err := get(t, server, verifier.ClientConfig(), "https://www.web.test/"); err != nil {
		t.Fatal(err)
	}
	if kept := len(verifier.verdicts.entries); kept != 1 {
		t.Fatalf("%d verdicts kept", kept)
	}
	if err := get(t, server, verifier.ClientConfig(), "https://other.web.test/"); err == nil {
		t.Fatal("a host the certificate does not name is accepted")
	}

	// Without the staple, and with every revocation source down, the same server is accepted with a warning
	// and its verdict not kept (TLSV-044, TLSV-050).
	bare := serve(t, []*issued{p.leaf, p.ca}, nil)
	offline := NewWebVerifier(p.check(), &network{}, Options{})
	if err := get(t, bare, offline.ClientConfig(), "https://www.web.test/"); err != nil {
		t.Fatalf("without a status: %v", err)
	}
	if kept := len(offline.verdicts.entries); kept != 0 {
		t.Fatalf("without a status, %d verdicts kept", kept)
	}
}

// TLSV-040 and TLSV-045: httptest's default certificate is refused, by crypto/tls under roots that do not
// hold it, and by the profile's rules under roots that do: it is valid for decades. Its RSA 2048 key alone
// would be accepted with a warning (TLSV-041).
func TestTLSV045HttptestsDefaultCertificateIsRefused(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)

	if err := get(t, server, corpusConfig(t), "https://example.com/"); err == nil {
		t.Fatal("accepted under roots that do not hold it")
	}
	own := NewWebVerifier(NewWebCheck([]*x509.Certificate{server.Certificate()}), nil, Options{}).ClientConfig()
	err := get(t, server, own, "https://example.com/")
	if refused, ok := errors.AsType[*refusedError](err); !ok || refused.verdict.Code != ValidityTooLong {
		t.Fatalf("under its own root: %v", err)
	}
}

// servers.md rule 14 and TLSV-044: the host hears the verdict of every judged handshake, so that a server accepted
// with revocation_unavailable is seen; a reused verdict is heard as well. A name crypto/tls refuses itself ends
// the handshake before the profile judges it, with crypto/tls's error, and is not heard.
func TestServerRule14_TheHostHearsTheWarningsOfAnAcceptedServer(t *testing.T) {
	p := newWebPKI(t)
	var mu sync.Mutex
	var heard []string
	opts := Options{Observe: func(host string, verdict Verdict) {
		mu.Lock()
		defer mu.Unlock()
		heard = append(heard, host+" "+string(verdict.Code)+" "+strings.Join(verdict.Warnings, ","))
	}}

	bare := serve(t, []*issued{p.leaf, p.ca}, nil)
	if err := get(t, bare, NewWebVerifier(p.check(), nil, opts).ClientConfig(), "https://www.web.test/"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(heard, []string{"www.web.test valid " + WarningRevocationUnavailable}) {
		t.Fatalf("heard %q", heard)
	}

	heard = nil
	server := serve(t, []*issued{p.leaf, p.ca}, respond(t, p.good(), p.ca.cert, p.ca))
	config := NewWebVerifier(p.check(), nil, opts).ClientConfig()
	for range 2 {
		if err := get(t, server, config, "https://www.web.test/"); err != nil {
			t.Fatal(err)
		}
	}
	if err := get(t, server, config, "https://other.web.test/"); err == nil {
		t.Fatal("a host the certificate does not name is accepted")
	}
	if !slices.Equal(heard, []string{"www.web.test valid ", "www.web.test valid "}) {
		t.Fatalf("heard %q", heard)
	}
}

// TLSV-050 and TLSV-051: an accepted web verdict is reused for the same chain and host until its revocation
// status is a day old, then the responder is asked again; another host is judged afresh.
func TestTLSV050AWebVerdictIsReusedUntilItsStatusIsADayOld(t *testing.T) {
	fetch := &network{ocsp: corpusFile(t, "ocsp/web-p256-good.der")}
	verifier := NewWebVerifier(corpusCheck(t), fetch, Options{})
	chain := corpusChain(t, "web-p256.pem", "web-ca.pem")
	verify := func(host string, now time.Time) Verdict { return verifier.Verify(t.Context(), chain, host, nil, now) }

	if v := verify("www.web.test", at); !v.Valid() || fetch.asked.Load() != 1 {
		t.Fatalf("first: %s %s, asked %d", v.Code, v.Detail, fetch.asked.Load())
	}
	if v := verify("www.web.test", at.Add(23*time.Hour)); !v.Valid() || fetch.asked.Load() != 1 {
		t.Fatalf("within the day: %s, asked %d; expected reuse", v.Code, fetch.asked.Load())
	}
	if v := verify("www.web.test", at.Add(24*time.Hour)); !v.Valid() || fetch.asked.Load() != 2 {
		t.Fatalf("a day on: %s, asked %d; expected the responder asked again", v.Code, fetch.asked.Load())
	}
	if v := verify("other.web.test", at); v.Code != NameMismatch {
		t.Fatalf("another host: %s", v.Code)
	}
	if v := verify("WWW.Web.Test", at.Add(24*time.Hour)); !v.Valid() || fetch.asked.Load() != 2 {
		t.Fatalf("the host in other case: %s, asked %d; expected reuse", v.Code, fetch.asked.Load())
	}
}

// TLSV-050: a refusal is never reused; every verification asks the responder again.
func TestTLSV050ARefusalIsJudgedAgainEveryTime(t *testing.T) {
	fetch := &network{ocsp: corpusFile(t, "ocsp/web-revoked-revoked.der")}
	verifier := NewWebVerifier(corpusCheck(t), fetch, Options{})
	chain := corpusChain(t, "web-revoked.pem", "web-ca.pem")
	for round := int64(1); round <= 3; round++ {
		if v := verifier.Verify(t.Context(), chain, "www.web.test", nil, at); v.Code != Revoked {
			t.Fatalf("round %d: %s", round, v.Code)
		}
		if fetch.asked.Load() != round {
			t.Fatalf("round %d: asked %d times, expected the responder each round", round, fetch.asked.Load())
		}
	}
	if kept := len(verifier.verdicts.entries); kept != 0 {
		t.Fatalf("%d verdicts kept", kept)
	}
}

// TLSV-044 and TLSV-050: a server no source gives a status for is accepted with revocation_unavailable; the
// verdict rests on no status, so every verification asks the responder and the CRL host again.
func TestTLSV044AServerWithoutStatusIsAcceptedWithAWarningAndNotReused(t *testing.T) {
	fetch := &network{}
	verifier := NewWebVerifier(corpusCheck(t), fetch, Options{})
	chain := corpusChain(t, "web-p256.pem", "web-ca.pem")
	for round := int64(1); round <= 2; round++ {
		if v := verifier.Verify(t.Context(), chain, "www.web.test", nil, at); !noStatus(v) {
			t.Fatalf("round %d: %s %q", round, v.Code, v.Warnings)
		}
		if fetch.asked.Load() != 2*round {
			t.Fatalf("round %d: asked %d times, expected OCSP and CRL each round", round, fetch.asked.Load())
		}
	}
	if kept := len(verifier.verdicts.entries); kept != 0 {
		t.Fatalf("%d verdicts kept", kept)
	}
}

// TLSV-041 and TLSV-050: an RSA-2048 server is accepted with key_phased_out, and a reused verdict reports
// the warning too.
func TestTLSV041AReusedVerdictKeepsItsWarning(t *testing.T) {
	verifier := NewWebVerifier(corpusCheck(t), nil, Options{})
	chain := corpusChain(t, "web-rsa2048.pem", "web-ca.pem")
	stapled := corpusFile(t, "ocsp/web-rsa2048-good.der")
	for _, detail := range []string{"valid", "reused"} {
		v := verifier.Verify(t.Context(), chain, "www.web.test", stapled, at)
		if !v.Valid() || v.Detail != detail || !slices.Equal(v.Warnings, []string{WarningKeyPhasedOut}) {
			t.Fatalf("%s: %s %q %q", detail, v.Code, v.Detail, v.Warnings)
		}
	}
}

// silent accepts connections and never answers, as a responder behind a firewall that drops packets does.
func silent(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, conn)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range held {
			_ = conn.Close()
		}
	})
	return listener.Addr().String()
}

// TLSV-044: each revocation source has its own share of the time, so a responder that accepts and never answers
// leaves the CRL its time and the CRL's status decides; when the CRL host is silent too, the server is accepted
// with revocation_unavailable once both shares are spent, not refused by a timeout of the handshake.
func TestTLSV044ASilentResponderLeavesTheCRLItsTime(t *testing.T) {
	crl, _ := plainServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(corpusFile(t, "crl/web-ca-empty.der"))
	})
	chain := corpusChain(t, "web-p256.pem", "web-ca.pem")
	opts := Options{OCSPTimeout: 200 * time.Millisecond, CRLTimeout: 300 * time.Millisecond}
	// judge reaches web-p256's responder (ocsp.web.test) and CRL host (crl.web.test) at the given addresses,
	// as the handshake does: one context for the whole budget.
	judge := func(ocsp, crl string) (Verdict, time.Duration) {
		addresses := map[string]string{"ocsp.web.test:80": ocsp, "crl.web.test:80": crl}
		fetch := NewHTTPFetcher(&http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addresses[address])
			},
		}})
		ctx, cancel := context.WithTimeout(t.Context(), opts.revocationBudget())
		defer cancel()
		start := time.Now()
		verdict := NewWebVerifier(corpusCheck(t), fetch, opts).Verify(ctx, chain, "www.web.test", nil, at)
		return verdict, time.Since(start)
	}

	verdict, took := judge(silent(t), crl.Listener.Addr().String())
	if !hasStatus(verdict) || verdict.ReusableUntil.IsZero() {
		t.Fatalf("silent responder, CRL up: %s %q %q", verdict.Code, verdict.Detail, verdict.Warnings)
	}
	if took > opts.revocationBudget() {
		t.Fatalf("took %v, more than the budget", took)
	}

	verdict, took = judge(silent(t), silent(t))
	if !noStatus(verdict) {
		t.Fatalf("both silent: %s %q %q", verdict.Code, verdict.Detail, verdict.Warnings)
	}
	if took < opts.ocspTimeout() || took > opts.revocationBudget()+time.Second {
		t.Fatalf("both silent took %v, want about %v", took, opts.revocationBudget())
	}
}

// TLSV-044: the egress transport's TLS handshake timeout exceeds the revocation budget by the network's own share,
// for the defaults and for what a host configures.
func TestTLSV044TheRevocationBudgetFitsInTheHandshakeTimeout(t *testing.T) {
	base, _ := http.DefaultTransport.(*http.Transport)
	if base == nil || base.TLSHandshakeTimeout <= 0 {
		t.Fatal("net/http's default transport has no TLS handshake timeout")
	}
	for _, opts := range []Options{{}, {OCSPTimeout: 10 * time.Second, CRLTimeout: 20 * time.Second}} {
		transport, err := NewTransport(opts)
		if err != nil {
			t.Skipf("no system roots: %v", err)
		}
		if want := base.TLSHandshakeTimeout + opts.ocspTimeout() + opts.crlTimeout(); transport.TLSHandshakeTimeout != want {
			t.Errorf("%+v: TLS handshake timeout %v, want %v", opts, transport.TLSHandshakeTimeout, want)
		}
	}
}
