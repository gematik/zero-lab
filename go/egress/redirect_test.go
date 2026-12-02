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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// redirectCase is a plain-http server that answers every request with a redirect to a loopback target, as anyone
// on the path of a plain-http fetch can: the OCSP responder's network, or the forward proxy itself. The target
// stands for a sidecar's admin port (POST /quitquitquit ends an Envoy) and counts what reaches it.
type redirectCase struct {
	name     string
	status   int
	viaProxy bool
}

var redirectCases = []redirectCase{
	{"302 direct", http.StatusFound, false},
	{"307 direct", http.StatusTemporaryRedirect, false},
	{"302 from the proxy", http.StatusFound, true},
	{"307 from the proxy", http.StatusTemporaryRedirect, true},
}

// redirecting starts the loopback target and the server that redirects to it. The responder URL is the
// redirecting server itself when it answers directly, or a host on the internet that the proxy, which is the
// redirecting server, answers for.
func redirecting(t *testing.T, c redirectCase) (responder string, proxy *Proxy, hits *atomic.Int32) {
	t.Helper()
	target, hits := plainServer(t, func(http.ResponseWriter, *http.Request) {})
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/quitquitquit", c.status)
	}))
	t.Cleanup(source.Close)
	if c.viaProxy {
		return "http://ocsp.example/", &Proxy{HTTP: proxyURL(t, source.URL)}, hits
	}
	return source.URL + "/", nil, hits
}

// servers.md rules 2 and 30: the revocation fetcher of the egress transport follows no redirect, so neither a
// responder's network nor the forward proxy can send an OCSP request or a CRL fetch on to loopback; a 3xx gives
// no status.
func TestServerRule2_ARevocationFetchFollowsNoRedirect(t *testing.T) {
	base, _ := http.DefaultTransport.(*http.Transport)
	for _, c := range redirectCases {
		t.Run(c.name, func(t *testing.T) {
			responder, proxy, hits := redirecting(t, c)
			fetch := revocationFetcher(base, Options{Proxy: proxy})
			if der, err := fetch.OCSP(t.Context(), responder, []byte{0x30, 0x00}); err == nil {
				t.Fatalf("OCSP: a redirect gave %d bytes", len(der))
			}
			if der, err := fetch.CRL(t.Context(), responder+"ca.crl"); err == nil {
				t.Fatalf("CRL: a redirect gave %d bytes", len(der))
			}
			if hits.Load() != 0 {
				t.Errorf("the loopback target was reached %d times", hits.Load())
			}
		})
	}
}

// servers.md rule 2: a host's own client given to HTTPFetcher follows no redirect either.
func TestServerRule2_TheHTTPFetcherFollowsNoRedirectOfTheHostsClient(t *testing.T) {
	responder, _, hits := redirecting(t, redirectCases[1])
	fetch := NewHTTPFetcher(&http.Client{})
	if _, err := fetch.OCSP(t.Context(), responder, []byte{0x30, 0x00}); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("err = %v, want the 307 as an answer", err)
	}
	if hits.Load() != 0 {
		t.Errorf("the loopback target was reached %d times", hits.Load())
	}
}

// servers.md rules 2 and 30: a request of the egress client marked SelfVerifying is not redirected; its marking
// would let the redirect's plain-http hop through to loopback.
func TestServerRule30_ASelfVerifyingRequestIsNotRedirected(t *testing.T) {
	for _, c := range redirectCases {
		t.Run(c.name, func(t *testing.T) {
			responder, proxy, hits := redirecting(t, c)
			client := clientVia(t, proxy, nil)
			request, _ := http.NewRequestWithContext(SelfVerifying(t.Context()), http.MethodPost, responder, strings.NewReader("request"))
			response, err := client.Do(request)
			if err == nil {
				_ = response.Body.Close()
			}
			if !errors.Is(err, ErrRedirected) {
				t.Fatalf("err = %v, want ErrRedirected", err)
			}
			if hits.Load() != 0 {
				t.Errorf("the loopback target was reached %d times", hits.Load())
			}
		})
	}
}
