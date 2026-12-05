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
	"fmt"
	"slices"
	"time"
)

var (
	// cipherSuites are TLS 1.2's; crypto/tls does not let TLS 1.3's be chosen.
	cipherSuites = []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	}
	tls13Suites = []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384}
	curves      = []tls.CurveID{tls.CurveP256, tls.CurveP384}
)

// outsideProfile names what crypto/tls negotiated outside TLSV-010 and TLSV-011, where it offers more than
// they allow: TLS 1.3's ChaCha20-Poly1305 suite cannot be left out of the offer, so it is refused when
// chosen. Empty when the connection is within them.
func outsideProfile(cs tls.ConnectionState) string {
	if cs.Version != tls.VersionTLS12 && cs.Version != tls.VersionTLS13 {
		return fmt.Sprintf("TLS version %#04x is not allowed (TLSV-010)", cs.Version)
	}
	if !slices.Contains(cipherSuites, cs.CipherSuite) && !slices.Contains(tls13Suites, cs.CipherSuite) {
		return tls.CipherSuiteName(cs.CipherSuite) + " is not allowed (TLSV-011)"
	}
	return ""
}

// WebVerifier is the web profile for TLS: a [WebCheck], its revocation sources through a [Fetcher], and
// reuse of accepted verdicts. Safe for concurrent use.
type WebVerifier struct {
	check    *WebCheck
	fetch    Fetcher
	opts     Options
	verdicts *verdictCache
}

// NewWebVerifier is the verifier for check, reaching responders and CRL hosts through fetch; without a fetch
// only a stapled response gives a status. A nil check trusts no root.
func NewWebVerifier(check *WebCheck, fetch Fetcher, opts Options) *WebVerifier {
	if check == nil {
		check = NewWebCheck(nil)
	}
	return &WebVerifier{check: check, fetch: fetch, opts: opts, verdicts: newVerdictCache(cacheSize)}
}

// Verify judges a server as the handshake does: chain is DER, end entity first, stapled the OCSP response
// the server sent, nil if none. A verdict reached with the same chain and host is reused while it may be
// (TLSV-050, TLSV-051). The OCSP and the CRL fetches each have their share of time ([Options.OCSPTimeout],
// [Options.CRLTimeout]) within ctx.
func (v *WebVerifier) Verify(ctx context.Context, chain [][]byte, host string, stapled []byte, now time.Time) Verdict {
	key := keyFor(host, chain)
	if reused, ok := v.verdicts.reusable(key, now); ok {
		return reused
	}
	fetch := v.fetch
	if fetch != nil {
		fetch = &budgeted{fetch: fetch, ocsp: v.opts.ocspTimeout(), crl: v.opts.crlTimeout()}
	}
	verdict := v.check.verify(ctx, chain, host, stapled, now, fetch)
	v.verdicts.keep(key, verdict, now)
	return verdict
}

// ClientConfig is a client configuration for web servers: the handshake of TLSV-010 to 012, crypto/tls's
// own verification against the check's roots, and the profile's remaining rules and revocation in
// VerifyConnection. The host sets ServerName, or lets net/http set it, and may add NextProtos and client
// certificates; it must not change the verification fields.
func (v *WebVerifier) ClientConfig() *tls.Config {
	// crypto/tls resumes no session without a ClientSessionCache, and none is set (TLSV-014).
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CipherSuites:     slices.Clone(cipherSuites),
		CurvePreferences: slices.Clone(curves),
		Renegotiation:    tls.RenegotiateNever,
		Time:             v.opts.now,
		RootCAs:          v.check.roots,
		VerifyConnection: v.verifyConnection,
	}
}

// verifyConnection is the check the configuration runs, on full and on resumed handshakes alike: crypto/tls
// calls VerifyConnection on both.
func (v *WebVerifier) verifyConnection(cs tls.ConnectionState) error {
	var verdict Verdict
	detail := outsideProfile(cs)
	switch {
	case detail != "":
		verdict = refuse(Invalid, detail)
	case cs.ServerName == "":
		// TLSV-024: the reference identity is the name the client asked for. crypto/tls reports it without
		// a trailing dot, and not for an IP address, which it sends no SNI for; such a connection has no
		// name to check and is refused.
		verdict = refuse(NameMismatch, "no server name to check the certificate against")
	default:
		chain := make([][]byte, len(cs.PeerCertificates))
		for i, cert := range cs.PeerCertificates {
			chain[i] = cert.Raw
		}
		ctx, cancel := context.WithTimeout(context.Background(), v.opts.revocationBudget())
		verdict = v.Verify(ctx, chain, cs.ServerName, cs.OCSPResponse, v.opts.now())
		cancel()
	}
	if v.opts.Observe != nil {
		v.opts.Observe(cs.ServerName, verdict)
	}
	if !verdict.Valid() {
		return &refusedError{verdict}
	}
	return nil
}

// budgeted gives each revocation source of one verification its own share of time: the OCSP fetches together
// end OCSPTimeout after the first starts, the CRL fetches CRLTimeout after theirs, so a responder that never
// answers leaves the CRL its time (TLSV-044). The shares run on the wall clock, not the verifier's, which may
// be fixed. One verification uses it from one goroutine.
type budgeted struct {
	fetch                     Fetcher
	ocsp, crl                 time.Duration
	ocspDeadline, crlDeadline time.Time
}

func (b *budgeted) OCSP(ctx context.Context, url string, request []byte) ([]byte, error) {
	ctx, cancel := within(ctx, &b.ocspDeadline, b.ocsp)
	defer cancel()
	return b.fetch.OCSP(ctx, url, request)
}

func (b *budgeted) CRL(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := within(ctx, &b.crlDeadline, b.crl)
	defer cancel()
	return b.fetch.CRL(ctx, url)
}

// within is ctx until deadline, which the first fetch of a source sets to share from now.
func within(ctx context.Context, deadline *time.Time, share time.Duration) (context.Context, context.CancelFunc) {
	if deadline.IsZero() {
		*deadline = time.Now().Add(share)
	}
	return context.WithDeadline(ctx, *deadline)
}
