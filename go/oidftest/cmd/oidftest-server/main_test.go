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

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json/v2"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/gematik/zero-lab/go/egress"
	"github.com/gematik/zero-lab/go/oidf"
	"github.com/gematik/zero-lab/go/oidftest"
	"github.com/gematik/zero-lab/go/openid"
)

// TestTask520_ARelyingPartyUnderTheWebProfileLogsInAtTheServer is the cluster's case in one process: the server on
// a DNS name with a CA generated at start, a relying party of go/oidf whose client is go/egress's web profile over
// the CA written out, onboarded on demand from its own server, logging in from PAR to the identity.
func TestTask520_ARelyingPartyUnderTheWebProfileLogsInAtTheServer(t *testing.T) {
	dir := t.TempDir()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	public := "https://localhost:" + strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)

	// The relying party's own server, under a CA of the test, from which the federation fetches its statement.
	rpCA, err := newAuthority(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rpCert, err := rpCA.issue("localhost", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rpCAPath := filepath.Join(dir, "rp-ca.pem")
	writeFile(t, rpCAPath, rpCA.pem())
	var statement struct {
		sync.Mutex
		sign func() ([]byte, error)
	}
	rpServer := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			statement.Lock()
			sign := statement.sign
			statement.Unlock()
			if r.URL.Path != "/.well-known/openid-federation" || sign == nil {
				http.NotFound(w, r)
				return
			}
			signed, err := sign()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/entity-statement+jwt")
			_, _ = w.Write(signed)
		}),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{*rpCert}},
		ReadHeaderTimeout: 5 * time.Second,
	}
	rpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = rpServer.ServeTLS(rpListener, "", "") }()
	t.Cleanup(func() { _ = rpServer.Close() })
	rpEntity := "https://localhost:" + strconv.Itoa(rpListener.Addr().(*net.TCPAddr).Port)

	caPath, anchorPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "trust-anchor.json")
	env := map[string]string{
		listenURLEnv:      "https://" + listener.Addr().String(),
		publicURLEnv:      public,
		caOutPathEnv:      caPath,
		trustAnchorOutEnv: anchorPath,
		relyingPartiesEnv: rpEntity,
		relyingPartyCAEnv: rpCAPath,
	}
	c, err := configFromEnv(func(name string) string { return env[name] }, os.ReadFile, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s, err := newServer(c, slog.New(slog.NewTextHandler(t.Output(), nil)), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- s.serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("serve: %v", err)
		}
	})

	// The relying party's side takes what the server wrote: the CA as its roots, the JWKS as its trust anchor.
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := parseCertificates(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	anchorJSON, err := os.ReadFile(anchorPath)
	if err != nil {
		t.Fatal(err)
	}
	var anchor jose.JSONWebKeySet
	if err := json.Unmarshal(anchorJSON, &anchor); err != nil || len(anchor.Keys) != 1 {
		t.Fatalf("the trust anchor written: %v", err)
	}
	var verdicts struct {
		sync.Mutex
		seen []egress.Verdict
	}
	verifier := egress.NewWebVerifier(egress.NewWebCheck(roots), nil, egress.Options{Observe: func(_ string, v egress.Verdict) {
		verdicts.Lock()
		verdicts.seen = append(verdicts.seen, v)
		verdicts.Unlock()
	}})
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: verifier.ClientConfig()}, Timeout: 30 * time.Second}

	keys := oidf.Keys{SignKID: "sign", DecryptKID: "enc", ClientKID: "client"}
	keys.Sign = newTestKey(t)
	agreement, err := newTestKey(t).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	keys.Decrypt = agreement
	keys.Client = selfSigned(t)
	rp, err := oidf.New(t.Context(), &oidf.RelyingPartyConfig{
		Subject:      rpEntity,
		FedMasterURL: public,
		FedMasterJWK: &oidf.Jwk{Key: &anchor.Keys[0]},
		RelyingParty: oidf.RelyingPartyMetadata{
			ClientName:          "rp",
			OrganizationName:    "Example",
			RedirectURIs:        []string{rpEntity + "/cb"},
			Keywords:            []string{"product_type:example", "product_type_version:0.0.0"},
			Contacts:            []string{"support@example.invalid"},
			TIFeaturesSupported: &oidf.TIFeatures{IDTokenVersionSupported: []string{"1.0.0"}},
		},
		FederationEntity: oidf.FederationEntity{Name: "rp", OrganizationName: "Example"},
		HTTPClient:       client,
		Documents:        oidf.NewMemoryDocuments(16, nil),
	}, keys)
	if err != nil {
		t.Fatal(err)
	}
	statement.Lock()
	statement.sign = rp.SignEntityStatement
	statement.Unlock()

	idp, err := rp.Client(t.Context(), s.federation.IDP().Issuer())
	if err != nil {
		t.Fatal(err)
	}
	login := openid.Login{State: rand.Text(), Nonce: rand.Text(), Verifier: openid.GenerateVerifier()}
	authenticationURL, err := idp.AuthenticationURL(t.Context(), login)
	if err != nil {
		t.Fatal(err)
	}
	callback := authorize(t, client, authenticationURL)
	identity, _, err := idp.ExchangeIdentity(t.Context(), login, callback.Query().Get("code"))
	if err != nil {
		t.Fatal(err)
	}
	if identity.Personal.DisplayName != oidftest.DefaultUser.DisplayName {
		t.Errorf("logged in as %q", identity.Personal.DisplayName)
	}

	// The same server under its address alone is what httptest gave before: the web profile refuses it (TLSV-024).
	byAddress := "https://" + listener.Addr().String() + "/.well-known/openid-federation"
	if response, err := client.Get(byAddress); err == nil {
		_ = response.Body.Close()
		t.Errorf("%s was accepted under the web profile", byAddress)
	}

	verdicts.Lock()
	defer verdicts.Unlock()
	if len(verdicts.seen) == 0 {
		t.Fatal("the web profile judged no handshake")
	}
	for _, v := range verdicts.seen {
		if v.Code != egress.Valid || !slices.Equal(v.Warnings, []string{egress.WarningRevocationUnavailable}) {
			t.Errorf("the web profile's verdict: %+v; want valid with only %s (TLSV-044)", v, egress.WarningRevocationUnavailable)
		}
	}
}

// authorize is the user agent at the authorization endpoint: where the IDP redirects to.
func authorize(t *testing.T, client *http.Client, authenticationURL string) *url.URL {
	t.Helper()
	agent := *client
	agent.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, authenticationURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := agent.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusFound {
		t.Fatalf("authorization endpoint: status %d", response.StatusCode)
	}
	location, err := url.Parse(response.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return location
}

// TestTask520_TheServerCertificateIsIssuedAgainBeforeItEnds holds the issuer to its schedule: the same
// certificate until two thirds of its lifetime, a new one after, each for the public host alone.
func TestTask520_TheServerCertificateIsIssuedAgainBeforeItEnds(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	ca, err := newAuthority(now)
	if err != nil {
		t.Fatal(err)
	}
	i, err := newIssuer(ca, "oidftest.example", clock)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := i.certificate()
	if !slices.Equal(first.Leaf.DNSNames, []string{"oidftest.example"}) || first.Leaf.NotAfter.Sub(first.Leaf.NotBefore) > serverLifetime+time.Minute {
		t.Fatalf("issued for %v until %v", first.Leaf.DNSNames, first.Leaf.NotAfter)
	}
	now = now.Add(serverLifetime / 2)
	if again, _ := i.certificate(); again != first {
		t.Error("issued again before two thirds of the lifetime")
	}
	now = now.Add(serverLifetime / 4)
	next, err := i.certificate()
	if err != nil || next == first || !now.Before(next.Leaf.NotAfter) {
		t.Errorf("not issued again after two thirds of the lifetime: %v", err)
	}
}

// TestTask520_AnIPAddressIsServedForClientsThatVerifyOne serves under an IP address: the certificate names it as an
// iPAddress, so a client with the CA's root reaches the master, while go/egress's web profile, which has no
// reference identity for an address (TLSV-024), still does not.
func TestTask520_AnIPAddressIsServedForClientsThatVerifyOne(t *testing.T) {
	dir := t.TempDir()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	public := "https://" + listener.Addr().String()
	caPath := filepath.Join(dir, "ca.pem")
	env := map[string]string{
		listenURLEnv:      public,
		publicURLEnv:      public,
		caOutPathEnv:      caPath,
		trustAnchorOutEnv: filepath.Join(dir, "anchor.json"),
	}
	c, err := configFromEnv(lookup(env, nil), os.ReadFile, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s, err := newServer(c, slog.New(slog.NewTextHandler(t.Output(), nil)), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- s.serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := parseCertificates(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(roots[0])
	plain := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}, Timeout: 10 * time.Second}
	response, err := plain.Get(public + "/.well-known/openid-federation")
	if err != nil {
		t.Fatalf("a client with the CA's root: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Errorf("the master's statement: status %d", response.StatusCode)
	}
	web := egress.NewWebVerifier(egress.NewWebCheck(roots), nil, egress.Options{})
	profiled := &http.Client{Transport: &http.Transport{TLSClientConfig: web.ClientConfig()}, Timeout: 10 * time.Second}
	if response, err := profiled.Get(public + "/.well-known/openid-federation"); err == nil {
		_ = response.Body.Close()
		t.Error("go/egress's web profile accepted an IP address (TLSV-024)")
	}
}

// TestServersRule17_AnInconsistentConfigurationDoesNotStart lists what the start refuses.
func TestServersRule17_AnInconsistentConfigurationDoesNotStart(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	ca, err := newAuthority(now)
	if err != nil {
		t.Fatal(err)
	}
	caPath, caKeyPath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key")
	writeFile(t, caPath, ca.pem())
	writeFile(t, caKeyPath, keyPEM(t, ca.key))
	other := newTestKey(t)
	otherPath := filepath.Join(dir, "other.key")
	writeFile(t, otherPath, keyPEM(t, other))
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Path := filepath.Join(dir, "p384.key")
	writeFile(t, p384Path, keyPEM(t, p384))
	server, err := ca.issue("oidftest.example", now)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writeFile(t, certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate[0]}))
	writeFile(t, keyPath, keyPEM(t, server.PrivateKey.(*ecdsa.PrivateKey)))
	expired, err := ca.issue("oidftest.example", now.Add(-2*serverLifetime))
	if err != nil {
		t.Fatal(err)
	}
	expiredPath, expiredKeyPath := filepath.Join(dir, "expired.crt"), filepath.Join(dir, "expired.key")
	writeFile(t, expiredPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: expired.Certificate[0]}))
	writeFile(t, expiredKeyPath, keyPEM(t, expired.PrivateKey.(*ecdsa.PrivateKey)))
	emptyPath := filepath.Join(dir, "empty.pem")
	writeFile(t, emptyPath, []byte("no certificate here\n"))

	valid := map[string]string{
		listenURLEnv:      "https://0.0.0.0:8443",
		publicURLEnv:      "https://oidftest.example:8443",
		caOutPathEnv:      filepath.Join(dir, "out.pem"),
		trustAnchorOutEnv: filepath.Join(dir, "anchor.json"),
	}
	if _, err := configFromEnv(lookup(valid, nil), os.ReadFile, now); err != nil {
		t.Fatalf("the valid configuration is refused: %v", err)
	}
	cases := []struct {
		name    string
		changed map[string]string
	}{
		{"no listener", map[string]string{listenURLEnv: ""}},
		{"a plaintext listener: the IDP needs mutual TLS", map[string]string{listenURLEnv: "http://0.0.0.0:8443"}},
		{"a listener without a port", map[string]string{listenURLEnv: "https://0.0.0.0"}},
		{"no public URL", map[string]string{publicURLEnv: ""}},
		{"a public URL of plain http", map[string]string{publicURLEnv: "http://oidftest.example"}},
		{"a public URL with a path", map[string]string{publicURLEnv: "https://oidftest.example/fed"}},
		{"a generated CA written nowhere", map[string]string{caOutPathEnv: ""}},
		{"a generated master key written nowhere", map[string]string{trustAnchorOutEnv: ""}},
		{"a CA without its key", map[string]string{caCertPathEnv: caPath}},
		{"a CA with another key", map[string]string{caCertPathEnv: caPath, caKeyPathEnv: otherPath}},
		{"a CA that is no CA", map[string]string{caCertPathEnv: certPath, caKeyPathEnv: keyPath}},
		{"a certificate without its key", map[string]string{caOutPathEnv: "", listenCertPathEnv: certPath}},
		{"a certificate with another key", map[string]string{caOutPathEnv: "", listenCertPathEnv: certPath, listenKeyPathEnv: otherPath}},
		{"a certificate beside a CA", map[string]string{listenCertPathEnv: certPath, listenKeyPathEnv: keyPath}},
		{"TLSV-043: a certificate for another host", map[string]string{caOutPathEnv: "", publicURLEnv: "https://other.example", listenCertPathEnv: certPath, listenKeyPathEnv: keyPath}},
		{"a certificate not valid now", map[string]string{caOutPathEnv: "", listenCertPathEnv: expiredPath, listenKeyPathEnv: expiredKeyPath}},
		{"a master key not on P-256", map[string]string{masterKeyPathEnv: p384Path}},
		{"a relying party of plain http", map[string]string{relyingPartiesEnv: "http://rp.example"}},
		{"an empty CA bundle for the relying parties", map[string]string{relyingPartyCAEnv: emptyPath}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := configFromEnv(lookup(valid, tc.changed), os.ReadFile, now); err == nil {
				t.Error("started")
			}
		})
	}

	given := map[string]string{caOutPathEnv: "", listenCertPathEnv: certPath, listenKeyPathEnv: keyPath, masterKeyPathEnv: otherPath, trustAnchorOutEnv: ""}
	if c, err := configFromEnv(lookup(valid, given), os.ReadFile, now); err != nil || c.certificate == nil || c.masterKey == nil {
		t.Errorf("a given certificate and master key are refused: %v", err)
	}
}

func lookup(base, changed map[string]string) func(string) string {
	return func(name string) string {
		if value, ok := changed[name]; ok {
			return value
		}
		return base[name]
	}
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func keyPEM(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func newTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// selfSigned is a client certificate for self_signed_tls_client_auth.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key := newTestKey(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "rp " + testOnly},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}
