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
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"
)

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

// fetcherTo is an HTTPFetcher that reaches web-p256's responder (ocsp.web.test) and CRL host (crl.web.test) at
// the given addresses.
func fetcherTo(ocsp, crl string) *HTTPFetcher {
	addresses := map[string]string{"ocsp.web.test:80": ocsp, "crl.web.test:80": crl}
	return NewHTTPFetcher(&http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addresses[address])
		},
	}})
}

// TLSV-044: each revocation source has its own share of the time, so a responder that accepts and never answers
// leaves the CRL its time and the CRL's status decides; when the CRL host is silent too, the server is accepted
// with revocation_unavailable once both shares are spent, not refused by a timeout of the handshake.
func TestTLSV044ASilentResponderLeavesTheCRLItsTime(t *testing.T) {
	crl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(corpusFile(t, "crl/web-ca-empty.der"))
	}))
	t.Cleanup(crl.Close)
	chain := [][]byte{corpusDER(t, "web-p256.pem"), corpusDER(t, "web-ca.pem")}
	opts := Options{OCSPTimeout: 200 * time.Millisecond, CRLTimeout: 300 * time.Millisecond, CacheSize: -1}
	judge := func(fetch Fetcher) (Verdict, time.Duration) {
		// As the handshake does: one context for the whole budget.
		ctx, cancel := context.WithTimeout(t.Context(), opts.revocationBudget())
		defer cancel()
		start := time.Now()
		verdict := NewWebVerifier(webCorpusCheck(t), fetch, opts).Verify(ctx, chain, "www.web.test", nil, at)
		return verdict, time.Since(start)
	}

	verdict, took := judge(fetcherTo(silent(t), crl.Listener.Addr().String()))
	if !verdict.Valid() || len(verdict.Warnings) != 0 || verdict.ReusableUntil.IsZero() {
		t.Fatalf("silent responder, CRL up: %s %q %q", verdict.Code, verdict.Detail, verdict.Warnings)
	}
	if took > opts.revocationBudget() {
		t.Fatalf("took %v, more than the budget", took)
	}

	verdict, took = judge(fetcherTo(silent(t), silent(t)))
	if !verdict.Valid() || !slices.Equal(verdict.Warnings, []string{WarningRevocationUnavailable}) {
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
	if base.TLSHandshakeTimeout <= 0 {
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
