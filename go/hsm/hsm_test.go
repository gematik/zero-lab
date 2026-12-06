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

package hsm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json/v2"
	"errors"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The shapes of the consumers' interfaces, restated here so that the module imports neither:
// kv.Unwrapper and kv.Wrapper of go/kv, and crypto.Signer.
type unwrapper interface {
	Unwrap(ctx context.Context, kekID string, iv, ciphertext, tag, associatedData []byte) ([]byte, error)
}

type wrapper interface {
	Wrap(ctx context.Context, kekID string, plaintext, associatedData []byte) (iv, ciphertext, tag []byte, err error)
}

// TASK-506 #2: a client is a keychain's unwrapper and wrapper, and its Signer a crypto.Signer,
// as go/hsmproxy v0.1.0's were.
var (
	_ unwrapper     = (*Client)(nil)
	_ wrapper       = (*Client)(nil)
	_ crypto.Signer = (*signer)(nil)
)

const (
	kekID = "pdp-db-aes256gcm-v1"
	sigID = "authserver-sig-es256-v1"
)

// fake serves the HTTP mapping over software keys made by the test, as strictly as the
// sidecar's profile reads a request (unknown fields, another media type), and refuses what the
// sidecar refuses: an unknown key, a wrong tag or associated data, and callers its allowlist
// does not name.
type fake struct {
	kek       cipher.AEAD
	sig       *ecdsa.PrivateKey
	callers   []string
	badSig    []byte
	health    string
	requests  atomic.Int32
	answer    func(http.ResponseWriter) bool
	redirects string
}

func newFake(t *testing.T) *fake {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fake{kek: aead, sig: sig, health: "SERVING"}
}

func refuse(w http.ResponseWriter, status, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, rpcStatus{Code: code, Message: message})
}

func answer(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.MarshalWrite(w, v)
}

// read decodes a request body as the profile does (HP-3, HP-6), or refuses it.
func read(w http.ResponseWriter, r *http.Request, v any) bool {
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" {
		refuse(w, http.StatusBadRequest, 3, "the body is application/json")
		return false
	}
	if err := json.UnmarshalRead(r.Body, v, json.RejectUnknownMembers(true)); err != nil {
		refuse(w, http.StatusBadRequest, 3, "not the operation's request")
		return false
	}
	return true
}

func (f *fake) admit(w http.ResponseWriter, r *http.Request) bool {
	if f.callers == nil {
		return true
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		refuse(w, http.StatusUnauthorized, 16, "no client certificate")
		return false
	}
	for _, uri := range r.TLS.PeerCertificates[0].URIs {
		if slices.Contains(f.callers, uri.String()) {
			return true
		}
	}
	refuse(w, http.StatusForbidden, 7, "the caller may not use the key")
	return false
}

func (f *fake) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/encrypt", func(w http.ResponseWriter, r *http.Request) {
		var req encryptRequest
		if !f.admit(w, r) || !read(w, r, &req) {
			return
		}
		if req.KeyID != kekID || req.Algorithm != "AES_256_GCM" {
			refuse(w, http.StatusNotFound, 5, "no such key")
			return
		}
		iv := make([]byte, 12)
		_, _ = rand.Read(iv)
		sealed := f.kek.Seal(nil, iv, req.Plaintext, req.AssociatedData)
		n := len(sealed) - 16
		answer(w, encryptResponse{IV: iv, Ciphertext: sealed[:n], Tag: sealed[n:]})
	})
	mux.HandleFunc("POST /v1/decrypt", func(w http.ResponseWriter, r *http.Request) {
		var req decryptRequest
		if !f.admit(w, r) || !read(w, r, &req) {
			return
		}
		if req.KeyID != kekID {
			refuse(w, http.StatusNotFound, 5, "no such key")
			return
		}
		plain, err := f.kek.Open(nil, req.IV, append(bytes.Clone(req.Ciphertext), req.Tag...), req.AssociatedData)
		if err != nil {
			refuse(w, http.StatusBadRequest, 3, "authentication failed")
			return
		}
		answer(w, decryptResponse{Plaintext: plain})
	})
	mux.HandleFunc("GET /v1/keys/{key_id}", func(w http.ResponseWriter, r *http.Request) {
		if !f.admit(w, r) {
			return
		}
		if r.PathValue("key_id") != sigID {
			refuse(w, http.StatusNotFound, 5, "no such key")
			return
		}
		der, err := x509.MarshalPKIXPublicKey(&f.sig.PublicKey)
		if err != nil {
			refuse(w, http.StatusInternalServerError, 13, "no key")
			return
		}
		answer(w, publicKeyResponse{PublicKeyDER: der})
	})
	mux.HandleFunc("POST /v1/sign", func(w http.ResponseWriter, r *http.Request) {
		var req signRequest
		if !f.admit(w, r) || !read(w, r, &req) {
			return
		}
		if req.KeyID != sigID || req.Algorithm != "NONE" {
			refuse(w, http.StatusBadRequest, 3, "no such key or algorithm")
			return
		}
		if f.badSig != nil {
			answer(w, signResponse{Signature: f.badSig})
			return
		}
		r1, s1, err := ecdsa.Sign(rand.Reader, f.sig, req.Data)
		if err != nil {
			refuse(w, http.StatusInternalServerError, 13, "no signature")
			return
		}
		raw := make([]byte, 64)
		r1.FillBytes(raw[:32])
		s1.FillBytes(raw[32:])
		answer(w, signResponse{Signature: raw, KeyID: sigID})
	})
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, healthResponse{Status: f.health, Version: "test"})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		if f.redirects != "" {
			http.Redirect(w, r, f.redirects, http.StatusTemporaryRedirect)
			return
		}
		if f.answer != nil && f.answer(w) {
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func serve(t *testing.T, listener net.Listener, f *fake, config *tls.Config) {
	t.Helper()
	server := &http.Server{Handler: f.handler(), TLSConfig: config, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if config != nil {
			_ = server.ServeTLS(listener, "", "")
			return
		}
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() { _ = server.Close() })
}

func socket(t *testing.T, f *fake) string {
	t.Helper()
	// A Unix socket path is limited to about a hundred bytes; t.TempDir is often longer.
	dir, err := os.MkdirTemp("", "hsm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "sidecar.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	serve(t, listener, f, nil)
	return "unix://" + path
}

func client(t *testing.T, config Config) *Client {
	t.Helper()
	c, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// exercise wraps and unwraps with associated data under the key_id scheme of A_28831, signs,
// and asks the health.
func exercise(t *testing.T, c *Client) {
	t.Helper()
	ctx := context.Background()
	plain, aad := []byte("thirty-two bytes of a keychain!!"), []byte("pdp-keychain-v1")
	iv, ciphertext, tag, err := c.Wrap(ctx, kekID, plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Unwrap(ctx, kekID, iv, ciphertext, tag, aad)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("unwrap: %x, %v", got, err)
	}
	if _, err := c.Unwrap(ctx, kekID, iv, ciphertext, tag, []byte("another entry")); err == nil {
		t.Fatal("other associated data unwrapped")
	}
	s, err := c.Signer(ctx, sigID)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("a token"))
	signature, err := s.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	public, ok := s.Public().(*ecdsa.PublicKey)
	if !ok || !ecdsa.VerifyASN1(public, digest[:], signature) {
		t.Fatal("the signature does not verify")
	}
	if err := c.Health(ctx); err != nil {
		t.Fatal(err)
	}
}

// Rule 29, TASK-506 #2: inside the pod over a Unix socket.
func TestTASK506OverAUnixSocket(t *testing.T) {
	exercise(t, client(t, Config{URL: socket(t, newFake(t))}))
}

// Rule 29, TASK-506 #2: plaintext TCP only where the operator accepts it, loopback included, as
// the sidecar's own listener has it; a URL of another form, a Unix socket with an HTTP client,
// and TCP without the caller's HTTP client are refused.
func TestTASK506PlaintextOnlyAccepted(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serve(t, listener, newFake(t), nil)
	plain := "http://" + listener.Addr().String()
	caller := &http.Client{Transport: &http.Transport{}}
	exercise(t, client(t, Config{URL: plain, HTTPClient: caller, PlaintextAccepted: true}))

	for _, config := range []Config{
		{URL: plain, HTTPClient: caller},
		{URL: "http://hsm-sidecar.zeta:8443", HTTPClient: caller},
		{URL: plain, PlaintextAccepted: true},
		{URL: "https://hsm-sidecar.zeta:8443"},
		{URL: "https://hsm-sidecar.zeta:8443", HTTPClient: caller, PlaintextAccepted: true},
		{URL: "https://hsm-sidecar.zeta", HTTPClient: caller},
		{URL: "https://hsm-sidecar.zeta:8443/v1", HTTPClient: caller},
		{URL: "https://user@hsm-sidecar.zeta:8443", HTTPClient: caller},
		{URL: "https://hsm-sidecar.zeta:8443?x=1", HTTPClient: caller},
		{URL: "unix:///run/sidecar.sock", HTTPClient: caller},
		{URL: "unix:///run/sidecar.sock", PlaintextAccepted: true},
		{URL: "unix://relative.sock"},
		{URL: "hsm-sidecar.zeta:8443"},
		{URL: "ftp://hsm-sidecar.zeta:21", HTTPClient: caller},
	} {
		if _, err := New(config); err == nil {
			t.Errorf("%+v was taken", config)
		}
	}
}

type pki struct {
	pool   *x509.CertPool
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	serial int64
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "TEST-ONLY hsm sidecar CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &pki{pool: pool, ca: ca, caKey: key, serial: 1}
}

func (p *pki) issue(t *testing.T, name string, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.serial++
	template := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	if usage == x509.ExtKeyUsageServerAuth {
		template.DNSNames = []string{"localhost"}
		template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	} else {
		uri, err := url.Parse(name)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = []*url.URL{uri}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func tlsClient(config *tls.Config) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: config}}
}

// Rule 29, A_28830, HP-4, TASK-506 #2: TLS verifies the sidecar; over mTLS the sidecar tells
// callers apart, and its refusal is an error with the google.rpc.Code, naming the operation and
// the key, never the data.
func TestTASK506TLSAndMTLSAndARefusalNamesOperationAndKey(t *testing.T) {
	p := newPKI(t)
	server := p.issue(t, "hsm-sidecar", x509.ExtKeyUsageServerAuth)

	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serve(t, plain, newFake(t), &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13})
	exercise(t, client(t, Config{
		URL:        "https://" + plain.Addr().String(),
		HTTPClient: tlsClient(&tls.Config{RootCAs: p.pool, MinVersion: tls.VersionTLS13}),
	}))

	mutual, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	restricted := newFake(t)
	restricted.callers = []string{"spiffe://zeta/authserver"}
	serve(t, mutual, restricted, &tls.Config{
		Certificates: []tls.Certificate{server},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    p.pool,
		MinVersion:   tls.VersionTLS13,
	})
	as := func(name string) *Client {
		return client(t, Config{URL: "https://" + mutual.Addr().String(), HTTPClient: tlsClient(&tls.Config{
			RootCAs:      p.pool,
			Certificates: []tls.Certificate{p.issue(t, name, x509.ExtKeyUsageClientAuth)},
			MinVersion:   tls.VersionTLS13,
		})})
	}
	exercise(t, as("spiffe://zeta/authserver"))

	secret := []byte("a key that must not reach a log line")
	_, _, _, err = as("spiffe://zeta/pdp").Wrap(context.Background(), kekID, secret, []byte("aad"))
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Code != 7 || refusal.HTTPStatus != http.StatusForbidden {
		t.Fatalf("not a refusal with PERMISSION_DENIED: %v", err)
	}
	if !strings.Contains(err.Error(), "Encrypt") || !strings.Contains(err.Error(), kekID) || strings.Contains(err.Error(), string(secret)) {
		t.Fatalf("the error does not name operation and key, or carries the data: %v", err)
	}

	untrusted := client(t, Config{
		URL:        "https://" + plain.Addr().String(),
		HTTPClient: tlsClient(&tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS13}),
	})
	if err := untrusted.Health(context.Background()); err == nil {
		t.Fatal("a sidecar the CA did not certify was taken")
	}
}

// TASK-506 #2: a signature that is not r||s of the curve, or does not verify, never leaves the
// signer.
func TestTASK506ASignatureIsVerifiedBeforeItIsReturned(t *testing.T) {
	f := newFake(t)
	c := client(t, Config{URL: socket(t, f)})
	s, err := c.Signer(context.Background(), sigID)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("a token"))
	for _, bad := range [][]byte{make([]byte, 64), bytes.Repeat([]byte{1}, 64), make([]byte, 63), {}} {
		f.badSig = bad
		if _, err := s.Sign(nil, digest[:], crypto.SHA256); err == nil {
			t.Errorf("%x was returned", bad)
		}
	}
	f.badSig = nil
	if _, err := s.Sign(nil, digest[:16], crypto.SHA256); err == nil {
		t.Error("a digest shorter than the hash was signed")
	}
	if _, err := s.Sign(nil, digest[:], crypto.Hash(0)); err == nil {
		t.Error("a message without a hash was signed")
	}
	if _, err := c.Signer(context.Background(), "unknown-sig-es256-v1"); err == nil {
		t.Error("a key the sidecar does not hold made a signer")
	}
}

// HP-5: a key_id the sidecar cannot serve is refused before anything is sent, so that no
// key_id reaches a path it could leave.
func TestHP5AKeyIDThatNeedsEscapingIsNeverSent(t *testing.T) {
	f := newFake(t)
	c := client(t, Config{URL: socket(t, f)})
	ctx := context.Background()
	for _, keyID := range []string{"", "../health", "a/b", "a b", "a?b", "ä", strings.Repeat("a", maxKeyIDLen+1)} {
		if _, err := c.Signer(ctx, keyID); err == nil {
			t.Errorf("%q made a signer", keyID)
		}
		if _, _, _, err := c.Wrap(ctx, keyID, []byte("x"), nil); err == nil {
			t.Errorf("%q wrapped", keyID)
		}
	}
	if n := f.requests.Load(); n != 0 {
		t.Fatalf("%d requests reached the sidecar", n)
	}
	if !addressable(strings.Repeat("a", maxKeyIDLen)) || !addressable("zeta-pep-es256-2026.12~1_a") {
		t.Fatal("a key_id the sidecar serves was refused")
	}
}

// TASK-506 #2: what the client reads of an answer is bounded and checked: a redirect is not
// followed, and an answer over the limit, of another media type, not the operation's message,
// or a refusal that is not a google.rpc.Status is an error, as is NOT_SERVING.
func TestTASK506AnAnswerIsCheckedBeforeItIsUsed(t *testing.T) {
	elsewhere := newFake(t)
	elsewhere.redirects = "http://127.0.0.1:1/v1/encrypt"
	if _, _, _, err := client(t, Config{URL: socket(t, elsewhere)}).Wrap(context.Background(), kekID, []byte("x"), nil); err == nil {
		t.Fatal("a redirect was followed")
	}

	for name, write := range map[string]func(http.ResponseWriter){
		"too large": func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"SERVING","version":"`))
			_, _ = w.Write(bytes.Repeat([]byte("a"), maxResponse))
			_, _ = w.Write([]byte(`"}`))
		},
		"not json": func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(`{"status":"SERVING"}`))
		},
		"not the message": func(w http.ResponseWriter) {
			answer(w, []string{"SERVING"})
		},
		"not a status": func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("oops"))
		},
		"not serving": func(w http.ResponseWriter) {
			answer(w, healthResponse{Status: "NOT_SERVING"})
		},
	} {
		f := newFake(t)
		f.answer = func(w http.ResponseWriter) bool { write(w); return true }
		err := client(t, Config{URL: socket(t, f)}).Health(context.Background())
		var refusal *Error
		if !errors.As(err, &refusal) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzFromP1363(f *testing.F) {
	f.Add(make([]byte, 64), 32)
	f.Add(bytes.Repeat([]byte{0xff}, 96), 48)
	f.Fuzz(func(t *testing.T, raw []byte, size int) {
		if size < 0 || size > 66 {
			return
		}
		der, err := fromP1363(raw, size)
		if err != nil {
			return
		}
		var sig struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(der, &sig); err != nil {
			t.Fatalf("%x made %x, which does not parse: %v", raw, der, err)
		}
		if sig.R.Sign() <= 0 || sig.S.Sign() <= 0 {
			t.Fatalf("%x made a non-positive component", raw)
		}
	})
}
