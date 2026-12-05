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
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TLSV-001 and TLSV-040: the host's internet client verifies under the web profile against the system's
// roots, so a server whose root the system does not hold is refused before a request is sent (TLSV-002).
func TestTLSV040TheEgressClientRefusesAnUnknownIssuer(t *testing.T) {
	client, err := NewClient(30*time.Second, Options{})
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport == http.DefaultTransport {
		t.Fatalf("transport %T is not a copy of the default transport", client.Transport)
	}
	config := transport.TLSClientConfig
	if config == nil || config.VerifyConnection == nil || config.InsecureSkipVerify || config.RootCAs == nil {
		t.Fatalf("the transport does not verify under the web profile: %+v", config)
	}
	if config.MinVersion != tls.VersionTLS12 || !transport.ForceAttemptHTTP2 || client.Timeout != 30*time.Second {
		t.Errorf("MinVersion %#04x, ForceAttemptHTTP2 %v, timeout %v", config.MinVersion, transport.ForceAttemptHTTP2, client.Timeout)
	}

	var reached atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}

	err = send(t.Context(), client, http.MethodGet, "https://example.com/")
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); !ok {
		t.Errorf("not refused for its certificate: %v", err)
	}
	if reached.Load() {
		t.Error("the request reached the server")
	}
}

// servers.md rule 30: the egress client sends nothing over plain http unless the caller marks the request as
// fetching data that proves itself, and the server is never reached.
func TestServerRule30_TheEgressClientRefusesPlainHTTP(t *testing.T) {
	server, hits := plainServer(t, func(http.ResponseWriter, *http.Request) {})
	if err := send(t.Context(), systemClient(t, nil), http.MethodGet, server.URL); !errors.Is(err, errPlainHTTP) {
		t.Fatalf("err = %v, want errPlainHTTP", err)
	}
	if hits.Load() != 0 {
		t.Error("the server was reached")
	}
}

// servers.md rule 30: OCSP responses, CRLs and the TSL prove themselves by their signatures and may travel over
// plain http.
func TestServerRule30_SelfVerifyingDataGoesOutOverPlainHTTP(t *testing.T) {
	server, hits := plainServer(t, func(http.ResponseWriter, *http.Request) {})
	if err := send(SelfVerifying(t.Context()), systemClient(t, nil), http.MethodGet, server.URL); err != nil || hits.Load() != 1 {
		t.Fatalf("%v, hits = %d, want 1", err, hits.Load())
	}
}

// servers.md rules 2 and 30: a redirect is a new request held to the same rule, so an https fetch cannot be sent on
// to plain http.
func TestServerRule30_ARedirectToPlainHTTPIsRefused(t *testing.T) {
	target, hits := plainServer(t, func(http.ResponseWriter, *http.Request) {})
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	t.Cleanup(source.Close)
	if err := send(t.Context(), clientVia(t, nil, source), http.MethodGet, source.URL); !errors.Is(err, errPlainHTTP) {
		t.Fatalf("err = %v, want errPlainHTTP", err)
	}
	if hits.Load() != 0 {
		t.Error("the redirect target was reached")
	}
}

// servers.md rule 30: a library that adds a client certificate clones the transport; the clone keeps the rule.
func TestServerRule30_AClonedEgressTransportKeepsTheRule(t *testing.T) {
	transport := systemClient(t, nil).Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &tls.Certificate{}, nil
	}
	server, hits := plainServer(t, func(http.ResponseWriter, *http.Request) {})
	if err := send(t.Context(), &http.Client{Transport: transport}, http.MethodGet, server.URL); !errors.Is(err, errPlainHTTP) {
		t.Fatalf("err = %v, want errPlainHTTP", err)
	}
	if hits.Load() != 0 {
		t.Error("the server was reached")
	}
}

// A peer of the deployment the host configured itself may be plain http: NewTransport has no egress rule and no
// forward proxy.
func TestNewTransportReachesAPeerOverPlainHTTP(t *testing.T) {
	transport, err := NewTransport(Options{})
	if err != nil {
		t.Skipf("no system roots: %v", err)
	}
	if transport.Proxy != nil {
		t.Error("the peer transport takes a forward proxy")
	}
	server, hits := plainServer(t, func(http.ResponseWriter, *http.Request) {})
	if err := send(t.Context(), &http.Client{Transport: transport}, http.MethodGet, server.URL); err != nil || hits.Load() != 1 {
		t.Fatalf("%v, hits = %d, want 1", err, hits.Load())
	}
}

// servers.md rule 24: a request timeout must leave time beyond the revocation fetches, or a silent responder would
// end every request before the profile's verdict.
func TestServerRule24_TheEgressClientsTimeoutExceedsTheRevocationFetches(t *testing.T) {
	opts := Options{OCSPTimeout: 2 * time.Second, CRLTimeout: 3 * time.Second}
	if _, err := NewClient(5*time.Second, opts); err == nil {
		t.Fatal("a timeout equal to the revocation budget is accepted")
	}
	if _, err := NewClient(6*time.Second, opts); err != nil && !strings.Contains(err.Error(), "root") {
		t.Fatalf("a timeout beyond the budget: %v", err)
	}
}

// redirecting is a plain-http server that answers every request with a redirect to a loopback target, as anyone
// on the path of a plain-http fetch can: the OCSP responder's network, or the forward proxy itself. The target
// stands for a sidecar's admin port (POST /quitquitquit ends an Envoy) and counts what reaches it. The responder
// URL is the redirecting server itself, or with viaProxy a host on the internet that the proxy, which is the
// redirecting server, answers for.
func redirecting(t *testing.T, status int, viaProxy bool) (responder string, via *proxy, hits *atomic.Int32) {
	t.Helper()
	target, hits := plainServer(t, func(http.ResponseWriter, *http.Request) {})
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/quitquitquit", status)
	}))
	t.Cleanup(source.Close)
	if viaProxy {
		return "http://ocsp.example/", &proxy{http: proxyURL(t, source.URL)}, hits
	}
	return source.URL + "/", nil, hits
}

// redirects runs test against a 302 and a 307, each from the responder's network and from the forward proxy, and
// fails when the loopback target was reached.
func redirects(t *testing.T, test func(t *testing.T, responder string, via *proxy)) {
	t.Helper()
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		for name, viaProxy := range map[string]bool{"direct": false, "from the proxy": true} {
			t.Run(fmt.Sprint(status, " ", name), func(t *testing.T) {
				responder, via, hits := redirecting(t, status, viaProxy)
				test(t, responder, via)
				if hits.Load() != 0 {
					t.Errorf("the loopback target was reached %d times", hits.Load())
				}
			})
		}
	}
}

// servers.md rules 2 and 30: the revocation fetcher of the egress transport follows no redirect, so neither a
// responder's network nor the forward proxy can send an OCSP request or a CRL fetch on to loopback; a 3xx gives
// no status.
func TestServerRule2_ARevocationFetchFollowsNoRedirect(t *testing.T) {
	base, _ := http.DefaultTransport.(*http.Transport)
	if base == nil {
		t.Fatal("net/http's default transport is no *http.Transport")
	}
	redirects(t, func(t *testing.T, responder string, via *proxy) {
		fetch := revocationFetcher(base, Options{proxy: via})
		if der, err := fetch.OCSP(t.Context(), responder, []byte{0x30, 0x00}); err == nil {
			t.Fatalf("OCSP: a redirect gave %d bytes", len(der))
		}
		if der, err := fetch.CRL(t.Context(), responder+"ca.crl"); err == nil {
			t.Fatalf("CRL: a redirect gave %d bytes", len(der))
		}
	})
}

// servers.md rule 2: a host's own client given to NewHTTPFetcher follows no redirect either.
func TestServerRule2_TheHTTPFetcherFollowsNoRedirectOfTheHostsClient(t *testing.T) {
	responder, _, hits := redirecting(t, http.StatusTemporaryRedirect, false)
	fetch := NewHTTPFetcher(&http.Client{})
	if _, err := fetch.OCSP(t.Context(), responder, []byte{0x30, 0x00}); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("err = %v, want the 307 as an answer", err)
	}
	if hits.Load() != 0 {
		t.Errorf("the loopback target was reached %d times", hits.Load())
	}
}

// servers.md rules 2 and 30: a request marked SelfVerifying on the egress client is not redirected. The marking
// would carry over to the redirect's target, so a 307 from a plain-http responder or from the proxy would send the
// request, method and body included, to loopback.
func TestServerRule30_ASelfVerifyingRequestIsNotRedirected(t *testing.T) {
	redirects(t, func(t *testing.T, responder string, via *proxy) {
		err := send(SelfVerifying(t.Context()), systemClient(t, via), http.MethodPost, responder)
		if !errors.Is(err, errRedirected) {
			t.Fatalf("err = %v, want errRedirected", err)
		}
	})
}
