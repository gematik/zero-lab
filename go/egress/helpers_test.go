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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

const corpusDir = "../../spec/pki-validation/testdata/"

// at is 2026-01-01T00:00:00Z, the reference time of every corpus case.
var at = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func corpusFile(t testing.TB, name string) []byte {
	t.Helper()
	body, err := os.ReadFile(corpusDir + name)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func corpusDER(t testing.TB, name string) []byte {
	t.Helper()
	block, _ := pem.Decode(corpusFile(t, name))
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("%s: no certificate", name)
	}
	return block.Bytes
}

// corpusChain is the DER of the named corpus certificates, end entity first.
func corpusChain(t testing.TB, names ...string) [][]byte {
	t.Helper()
	chain := make([][]byte, len(names))
	for i, name := range names {
		chain[i] = corpusDER(t, name)
	}
	return chain
}

// corpusCheck is the web profile over the corpus's root in place of the system's (TLSV-040).
func corpusCheck(t testing.TB) *WebCheck {
	t.Helper()
	root, err := x509.ParseCertificate(corpusDER(t, "web-root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return NewWebCheck([]*x509.Certificate{root})
}

// network answers OCSP and CRL requests with fixed bytes, nil for a source that does not answer, and counts
// what it is asked.
type network struct {
	ocsp, crl []byte
	asked     atomic.Int64
}

func (n *network) OCSP(context.Context, string, []byte) ([]byte, error) { return n.answer(n.ocsp) }

func (n *network) CRL(context.Context, string) ([]byte, error) { return n.answer(n.crl) }

func (n *network) answer(der []byte) ([]byte, error) {
	n.asked.Add(1)
	if der == nil {
		return nil, errors.New("down")
	}
	return der, nil
}

func hasStatus(v Verdict) bool { return v.Valid() && len(v.Warnings) == 0 }

func noStatus(v Verdict) bool {
	return v.Valid() && slices.Equal(v.Warnings, []string{WarningRevocationUnavailable})
}

// issued is a test certificate with its key; keys exist only for the test's run.
type issued struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// issue signs template with parent's key, or self-signs it when parent is nil; the certificate's key is a
// fresh P-256 key unless one is given.
func issue(t testing.TB, template *x509.Certificate, parent *issued, key ...crypto.Signer) *issued {
	t.Helper()
	own := &issued{cert: template}
	if len(key) > 0 {
		own.key = key[0]
	} else {
		generated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		own.key = generated
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = serial
	if parent == nil {
		parent = own
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.cert, own.key.Public(), parent.key)
	if err != nil {
		t.Fatal(err)
	}
	if own.cert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	return own
}

func caTemplate(name string, notBefore time.Time) *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{Country: []string{"DE"}, Organization: []string{"TEST-ONLY"}, CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(5 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func serverTemplate(host string, notBefore time.Time) *x509.Certificate {
	return &x509.Certificate{
		Subject:      pkix.Name{Country: []string{"DE"}, Organization: []string{"TEST-ONLY"}, CommonName: host},
		NotBefore:    notBefore,
		NotAfter:     notBefore.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
		SubjectKeyId: []byte{1, 2, 3, 4},
	}
}

// webPKI is a root, a CA and a server certificate for www.web.test, valid since an hour before now.
type webPKI struct {
	now            time.Time
	root, ca, leaf *issued
}

func newWebPKI(t *testing.T, change ...func(server *x509.Certificate)) webPKI {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	root := issue(t, caTemplate("TLSV Web Root TEST-ONLY", now.Add(-time.Hour)), nil)
	ca := issue(t, caTemplate("TLSV Web CA TEST-ONLY", now.Add(-time.Hour)), root)
	server := serverTemplate("www.web.test", now.Add(-time.Hour))
	for _, f := range change {
		f(server)
	}
	return webPKI{now: now, root: root, ca: ca, leaf: issue(t, server, ca)}
}

func (p webPKI) check() *WebCheck { return NewWebCheck([]*x509.Certificate{p.root.cert}) }

// judge is the verdict on the server with stapled as its only source of status.
func (p webPKI) judge(t *testing.T, stapled []byte) Verdict {
	t.Helper()
	return p.check().verify(t.Context(), [][]byte{p.leaf.cert.Raw, p.ca.cert.Raw}, "www.web.test", stapled, p.now, nil)
}

// good is a "good" response about the server, as its CA signs it a minute before now, valid for an hour.
func (p webPKI) good() ocsp.Response {
	return ocsp.Response{Status: ocsp.Good, SerialNumber: p.leaf.cert.SerialNumber, ThisUpdate: p.now.Add(-time.Minute), NextUpdate: p.now.Add(time.Hour)}
}

// respond is the DER of response with a CertID that names the issuer named, signed by signer, whose
// certificate is sent along unless it is named itself.
func respond(t testing.TB, response ocsp.Response, named *x509.Certificate, signer *issued) []byte {
	t.Helper()
	response.IssuerHash = crypto.SHA256
	if !signer.cert.Equal(named) {
		response.Certificate = signer.cert
	}
	der, err := ocsp.CreateResponse(named, signer.cert, response, signer.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// serve starts a TLS server presenting chain with the OCSP response staple.
func serve(t *testing.T, chain []*issued, staple []byte) *httptest.Server {
	t.Helper()
	certificate := tls.Certificate{PrivateKey: chain[0].key, OCSPStaple: staple}
	for _, cert := range chain {
		certificate.Certificate = append(certificate.Certificate, cert.cert.Raw)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// get asks server for url with config, whatever the URL's host resolves to, on a connection of its own.
func get(t *testing.T, server *httptest.Server, config *tls.Config, url string) error {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   config,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		},
	}}
	response, err := client.Get(url)
	if err != nil {
		return err
	}
	return response.Body.Close()
}

// plainServer is a plain-http server that counts what reaches it.
func plainServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	return server, &hits
}

// systemClient is the egress client over the system's roots, with proxy as its forward proxy.
func systemClient(t *testing.T, proxy *proxy) *http.Client {
	t.Helper()
	client, err := NewClient(30*time.Second, Options{proxy: proxy})
	if err != nil {
		t.Skipf("no system roots: %v", err)
	}
	return client
}

// send does a request with client and reports its error, the response closed.
func send(ctx context.Context, client *http.Client, method, url string) error {
	request, err := http.NewRequestWithContext(ctx, method, url, http.NoBody)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	return response.Body.Close()
}
