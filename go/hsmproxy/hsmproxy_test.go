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

package hsmproxy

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
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/gematik/zero-lab/go/hsmproxy/internal/pb"
)

// The shapes of the consumers' interfaces, restated here so that the module imports neither:
// kv.Unwrapper and kv.Wrapper of go/kv, and crypto.Signer.
type unwrapper interface {
	Unwrap(ctx context.Context, kekID string, iv, ciphertext, tag, associatedData []byte) ([]byte, error)
}

type wrapper interface {
	Wrap(ctx context.Context, kekID string, plaintext, associatedData []byte) (iv, ciphertext, tag []byte, err error)
}

// TASK-450 #2: a client is a keychain's unwrapper and wrapper, and its Signer a crypto.Signer.
var (
	_ unwrapper     = (*Client)(nil)
	_ wrapper       = (*Client)(nil)
	_ crypto.Signer = (*signer)(nil)
)

const (
	kekID = "pdp-db-aes256gcm-v1"
	sigID = "authserver-sig-es256-v1"
)

// fake is the proxy's interface over software keys made by the test, refusing what the real one
// refuses: an unknown key, a wrong tag or associated data, and callers its allowlist does not name.
type fake struct {
	pb.UnimplementedHsmProxyServiceServer
	kek     cipher.AEAD
	sig     *ecdsa.PrivateKey
	callers []string
	badSig  []byte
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
	return &fake{kek: aead, sig: sig}
}

func (f *fake) admit(ctx context.Context) error {
	if f.callers == nil {
		return nil
	}
	p, ok := peer.FromContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "no peer")
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.PeerCertificates) == 0 {
		return status.Error(codes.Unauthenticated, "no client certificate")
	}
	for _, uri := range info.State.PeerCertificates[0].URIs {
		if slices.Contains(f.callers, uri.String()) {
			return nil
		}
	}
	return status.Error(codes.PermissionDenied, "the caller may not use the key")
}

func (f *fake) Encrypt(ctx context.Context, req *pb.EncryptRequest) (*pb.EncryptResponse, error) {
	if err := f.admit(ctx); err != nil {
		return nil, err
	}
	if req.GetKeyId() != kekID {
		return nil, status.Error(codes.NotFound, "no such key")
	}
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	sealed := f.kek.Seal(nil, iv, req.GetPlaintext(), req.GetAssociatedData())
	n := len(sealed) - 16
	return &pb.EncryptResponse{Iv: iv, Ciphertext: sealed[:n], Tag: sealed[n:]}, nil
}

func (f *fake) Decrypt(ctx context.Context, req *pb.DecryptRequest) (*pb.DecryptResponse, error) {
	if err := f.admit(ctx); err != nil {
		return nil, err
	}
	if req.GetKeyId() != kekID {
		return nil, status.Error(codes.NotFound, "no such key")
	}
	plain, err := f.kek.Open(nil, req.GetIv(), append(bytes.Clone(req.GetCiphertext()), req.GetTag()...), req.GetAssociatedData())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "authentication failed")
	}
	return &pb.DecryptResponse{Plaintext: plain}, nil
}

func (f *fake) GetPublicKey(ctx context.Context, req *pb.GetPublicKeyRequest) (*pb.GetPublicKeyResponse, error) {
	if err := f.admit(ctx); err != nil {
		return nil, err
	}
	if req.GetKeyId() != sigID {
		return nil, status.Error(codes.NotFound, "no such key")
	}
	der, err := x509.MarshalPKIXPublicKey(&f.sig.PublicKey)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.GetPublicKeyResponse{PublicKeyDer: der}, nil
}

func (f *fake) Sign(ctx context.Context, req *pb.SignRequest) (*pb.SignResponse, error) {
	if err := f.admit(ctx); err != nil {
		return nil, err
	}
	if req.GetKeyId() != sigID || req.GetAlgorithm() != pb.DigestAlgorithm_NONE {
		return nil, status.Error(codes.InvalidArgument, "no such key or algorithm")
	}
	if f.badSig != nil {
		return &pb.SignResponse{Signature: f.badSig}, nil
	}
	r, s, err := ecdsa.Sign(rand.Reader, f.sig, req.GetData())
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return &pb.SignResponse{Signature: raw, KeyId: sigID}, nil
}

func (f *fake) HealthCheck(context.Context, *pb.HealthCheckRequest) (*pb.HealthCheckResponse, error) {
	return &pb.HealthCheckResponse{Status: pb.HealthCheckResponse_SERVING}, nil
}

func serve(t *testing.T, listener net.Listener, f *fake, opts ...grpc.ServerOption) {
	t.Helper()
	server := grpc.NewServer(opts...)
	pb.RegisterHsmProxyServiceServer(server, f)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
}

func socket(t *testing.T, f *fake) string {
	t.Helper()
	// A Unix socket path is limited to about a hundred bytes; t.TempDir is often longer.
	dir, err := os.MkdirTemp("", "hsmproxy")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "proxy.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	serve(t, listener, f)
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

// exercise wraps and unwraps with associated data under the key_id scheme of A_28831, and signs.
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
	if !ecdsa.VerifyASN1(s.Public().(*ecdsa.PublicKey), digest[:], signature) {
		t.Fatal("the signature does not verify")
	}
	if err := c.Health(ctx); err != nil {
		t.Fatal(err)
	}
}

// Rule 29, TASK-450 #3: inside the pod over a Unix socket.
func TestTASK450OverAUnixSocket(t *testing.T) {
	exercise(t, client(t, Config{Target: socket(t, newFake(t))}))
}

// Rule 29, TASK-450 #3: plaintext TCP on loopback needs no acceptance; elsewhere it does, and a
// Unix socket takes no TLS.
func TestTASK450PlaintextOnlyOnLoopbackOrAccepted(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serve(t, listener, newFake(t))
	exercise(t, client(t, Config{Target: listener.Addr().String()}))

	for _, config := range []Config{
		{Target: "hsm-proxy.zeta:50051"},
		{Target: "10.0.0.7:50051"},
		{Target: "unix:///run/proxy.sock", TLS: &tls.Config{}},
		{Target: "unix://relative.sock"},
		{Target: "10.0.0.7:50051", TLS: &tls.Config{}, PlaintextAccepted: true},
		{Target: "hsm-proxy.zeta"},
	} {
		if _, err := New(config); err == nil {
			t.Errorf("%+v was taken", config)
		}
	}
	accepted := client(t, Config{Target: "hsm-proxy.zeta:50051", PlaintextAccepted: true})
	if accepted == nil {
		t.Fatal("accepted plaintext refused")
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
		Subject:               pkix.Name{CommonName: "TEST-ONLY hsm-proxy CA"},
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

// Rule 29 and A_28830, TASK-450 #3: TLS verifies the proxy; over mTLS the proxy tells callers
// apart, and its refusal is an error that names the operation and the key, never the data.
func TestTASK450TLSAndMTLSAndARefusalNamesOperationAndKey(t *testing.T) {
	p := newPKI(t)
	server := p.issue(t, "hsm-proxy", x509.ExtKeyUsageServerAuth)
	f := newFake(t)

	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serve(t, plain, f, grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13})))
	exercise(t, client(t, Config{Target: plain.Addr().String(), TLS: &tls.Config{RootCAs: p.pool, MinVersion: tls.VersionTLS13}}))

	mutual, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	restricted := newFake(t)
	restricted.callers = []string{"spiffe://zeta/authserver"}
	serve(t, mutual, restricted, grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{server},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    p.pool,
		MinVersion:   tls.VersionTLS13,
	})))
	as := func(name string) *Client {
		return client(t, Config{Target: mutual.Addr().String(), TLS: &tls.Config{
			RootCAs:      p.pool,
			Certificates: []tls.Certificate{p.issue(t, name, x509.ExtKeyUsageClientAuth)},
			MinVersion:   tls.VersionTLS13,
		}})
	}
	exercise(t, as("spiffe://zeta/authserver"))

	secret := []byte("a key that must not reach a log line")
	_, _, _, err = as("spiffe://zeta/pdp").Wrap(context.Background(), kekID, secret, []byte("aad"))
	var refusal *Error
	if !errors.As(err, &refusal) || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("not a refusal: %v", err)
	}
	if !strings.Contains(err.Error(), "Encrypt") || !strings.Contains(err.Error(), kekID) || strings.Contains(err.Error(), string(secret)) {
		t.Fatalf("the error does not name operation and key, or carries the data: %v", err)
	}

	untrusted := client(t, Config{Target: plain.Addr().String(), TLS: &tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS13}})
	if err := untrusted.Health(context.Background()); err == nil {
		t.Fatal("a proxy the CA did not certify was taken")
	}
}

// A signature that is not r||s of the curve, or does not verify, never leaves the signer.
func TestTASK450ASignatureIsVerifiedBeforeItIsReturned(t *testing.T) {
	f := newFake(t)
	c := client(t, Config{Target: socket(t, f)})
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
		t.Error("a key the proxy does not hold made a signer")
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
