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

package titls

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gematik/zero-lab/go/tipki"
)

// servers.md rules 2 and 30: the OCSP fetches follow no redirect, whatever the host's client does, so a responder's
// network cannot send a query on to loopback; a 3xx gives no status.
func TestServerRule2_TheHTTPFetcherFollowsNoRedirect(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		var hits atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
		t.Cleanup(target.Close)
		source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/quitquitquit", status)
		}))
		t.Cleanup(source.Close)
		fetch := NewHTTPFetcher(&http.Client{})
		if der, err := fetch.OCSP(t.Context(), source.URL, []byte{0x30, 0x00}); err == nil {
			t.Fatalf("%d: a redirect gave %d bytes", status, len(der))
		}
		if hits.Load() != 0 {
			t.Errorf("%d: the loopback target was reached", status)
		}
	}
}

// hanging is a responder that accepts every query and never answers.
type hanging struct{}

func (hanging) OCSP(ctx context.Context, _ string, _ []byte) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (hanging) CRL(ctx context.Context, _ string) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// silentTiServer is tiServer's TI server without a staple and with a responder named, so that the responder must
// be asked.
func silentTiServer(t *testing.T) (*httptest.Server, *tipki.TrustStore) {
	t.Helper()
	now := time.Now()
	root := issue(t, caTemplate("GEM.RCA90 TEST-ONLY", now.Add(-time.Hour)), nil)
	ca := issue(t, caTemplate("GEM.KOMP-CA90 TEST-ONLY", now.Add(-time.Hour)), root)
	template := serverTemplate("svc.ti.test", now.Add(-time.Hour))
	template.Policies = []x509.OID{mustOID(t, "1.2.276.0.76.4.163"), tipki.CertFdTLSS.OID()}
	template.OCSPServer = []string{"http://ocsp.ti.test/"}
	leaf := issue(t, template, ca)
	server, _ := serve(t, []*issued{leaf, ca}, nil)
	return server, &tipki.TrustStore{
		Roots:         []*x509.Certificate{root.cert},
		Intermediates: []tipki.Intermediate{{Certificate: ca.cert, Provider: "TEST-ONLY"}},
		CATypes:       map[string][]x509.OID{string(ca.cert.Raw): {tipki.CertFdTLSS.OID()}},
	}
}

// TLSV-032: a responder that never answers refuses the server with ocsp_unavailable once the revocation timeout
// ends, within the transport's TLS handshake timeout, not with a timeout of the handshake.
func TestTLSV032ASilentResponderRefusesWithOCSPUnavailable(t *testing.T) {
	server, store := silentTiServer(t)
	responder := tipki.NewOCSPChecker(OCSPTransport(hanging{}))
	config := NewTiVerifier(NewTrustSource(store), responder, Options{RevocationTimeout: 300 * time.Millisecond}).ClientConfig()
	c := client(server, config)
	c.Transport.(*http.Transport).TLSHandshakeTimeout = 2 * time.Second
	start := time.Now()
	err := get(t, c, "https://svc.ti.test/")
	if refused, ok := errors.AsType[*RefusedError](err); !ok || refused.Verdict.Code != OCSPUnavailable {
		t.Fatalf("err = %v, want ocsp_unavailable", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("took %v", took)
	}
}

// TLSV-032: the default revocation timeout leaves the network at least half of net/http's TLS handshake timeout,
// which the hosts' transports keep, and is no shorter than the 5 s a TI responder takes at most (A_26536).
func TestTLSV032TheDefaultRevocationTimeoutFitsInTheHandshakeTimeout(t *testing.T) {
	handshake := http.DefaultTransport.(*http.Transport).TLSHandshakeTimeout
	if DefaultRevocationTimeout > handshake/2 || DefaultRevocationTimeout < 5*time.Second {
		t.Fatalf("DefaultRevocationTimeout %v against a TLS handshake timeout of %v", DefaultRevocationTimeout, handshake)
	}
}

// servers.md rule 14: the host hears the verdict of every handshake the profile judges, accepted or refused, and
// LogVerdicts writes a refusal at Warn with its host and code.
func TestServerRule14_TheHostHearsEveryVerdict(t *testing.T) {
	server, _, store := tiServer(t)
	var mu sync.Mutex
	var codes []Code
	observe := func(_ string, verdict Verdict) {
		mu.Lock()
		defer mu.Unlock()
		codes = append(codes, verdict.Code)
	}
	config := NewTiVerifier(NewTrustSource(store), nil, Options{Observe: observe}).ClientConfig()
	if err := get(t, client(server, config), "https://svc.ti.test/"); err != nil {
		t.Fatal(err)
	}
	if err := get(t, client(server, config), "https://other.ti.test/"); err == nil {
		t.Fatal("another host is accepted")
	}
	if len(codes) != 2 || codes[0] != Valid || codes[1] != NameMismatch {
		t.Fatalf("heard %q", codes)
	}

	var out bytes.Buffer
	LogVerdicts(slog.New(slog.NewJSONHandler(&out, nil)))("svc.ti.test", Verdict{Code: OCSPUnavailable, Detail: "no answer"})
	for _, want := range []string{`"level":"WARN"`, `"host":"svc.ti.test"`, `"code":"ocsp_unavailable"`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("log %s lacks %s", out.String(), want)
		}
	}
}
