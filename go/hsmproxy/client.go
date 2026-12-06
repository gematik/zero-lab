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

// Package hsmproxy is a client of gematik's HSM proxy interface (gemSpec_ZETA A_28829,
// gematik.zetaguard.hsmproxy.v1), as rust/ti-hsm-sidecar serves it: AES-256-GCM key wrapping
// for a keychain, and ECDSA signing as a [crypto.Signer].
//
// Its methods have the shapes of the consumers' small interfaces, so that a keychain takes a
// [*Client] as its unwrapper and wrapper without either module importing the other.
package hsmproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/gematik/zero-lab/go/hsmproxy/internal/pb"
)

// Config says how to reach the proxy, in the modes of servers.md rule 29.
type Config struct {
	// Target is unix:///absolute/path for the socket inside the pod, or host:port over TCP.
	Target string
	// TLS, for TCP, is the client's TLS: the CA that verifies the proxy and, for mTLS, the
	// client certificate by which the proxy tells components apart (A_28830). Nil is
	// plaintext. A Unix socket takes none.
	TLS *tls.Config
	// PlaintextAccepted is the operator's statement that the deployment protects a plaintext
	// TCP connection to an address other than loopback. Without it, such a target is refused.
	PlaintextAccepted bool
	// CallTimeout bounds each call that has no context of its own, which is every
	// [crypto.Signer.Sign]. Zero means ten seconds.
	CallTimeout time.Duration
}

// Client is a connection to the proxy, safe for concurrent use.
type Client struct {
	conn    *grpc.ClientConn
	api     pb.HsmProxyServiceClient
	timeout time.Duration
}

// New checks config and prepares a connection; the first call connects.
func New(config Config) (*Client, error) {
	creds, target, err := transport(config)
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, fmt.Errorf("hsmproxy: %w", err)
	}
	timeout := config.CallTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Client{conn: conn, api: pb.NewHsmProxyServiceClient(conn), timeout: timeout}, nil
}

func transport(config Config) (credentials.TransportCredentials, string, error) {
	if path, ok := strings.CutPrefix(config.Target, "unix://"); ok {
		if !strings.HasPrefix(path, "/") {
			return nil, "", errors.New("hsmproxy: a Unix socket target is unix:///absolute/path")
		}
		if config.TLS != nil {
			return nil, "", errors.New("hsmproxy: a Unix socket takes no TLS")
		}
		return insecure.NewCredentials(), config.Target, nil
	}
	host, _, err := net.SplitHostPort(config.Target)
	if err != nil || host == "" {
		return nil, "", fmt.Errorf("hsmproxy: target %q is neither unix:///path nor host:port", config.Target)
	}
	// The target goes to the resolver as given; a scheme other than unix would let a name
	// choose a resolver here.
	target := "passthrough:///" + config.Target
	if config.TLS != nil {
		if config.PlaintextAccepted {
			return nil, "", errors.New("hsmproxy: TLS and accepted plaintext exclude each other")
		}
		return credentials.NewTLS(config.TLS.Clone()), target, nil
	}
	if loopback(host) || config.PlaintextAccepted {
		return insecure.NewCredentials(), target, nil
	}
	return nil, "", fmt.Errorf("hsmproxy: plaintext to %s needs TLS, or the operator's acceptance", config.Target)
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// Close closes the connection.
func (c *Client) Close() error {
	return c.conn.Close()
}

// Wrap encrypts plaintext under the key kekID with AES-256-GCM, binding associatedData; the
// proxy chooses the IV. This is a keychain's wrapper.
func (c *Client) Wrap(ctx context.Context, kekID string, plaintext, associatedData []byte) (iv, ciphertext, tag []byte, err error) {
	resp, err := c.api.Encrypt(ctx, &pb.EncryptRequest{
		KeyId:          kekID,
		Plaintext:      plaintext,
		Algorithm:      pb.SymmetricEncryptionAlgorithm_AES_256_GCM,
		AssociatedData: associatedData,
	})
	if err != nil {
		return nil, nil, nil, refused("Encrypt", kekID, err)
	}
	if len(resp.GetIv()) != 12 || len(resp.GetTag()) != 16 || len(resp.GetCiphertext()) != len(plaintext) {
		return nil, nil, nil, fmt.Errorf("hsmproxy: Encrypt under %s: the answer is not AES-256-GCM of the plaintext", kekID)
	}
	return resp.GetIv(), resp.GetCiphertext(), resp.GetTag(), nil
}

// Unwrap decrypts what [Client.Wrap] made under kekID, and fails if associatedData is not the
// one bound. This is a keychain's unwrapper; the plaintext is the caller's, to clear.
func (c *Client) Unwrap(ctx context.Context, kekID string, iv, ciphertext, tag, associatedData []byte) ([]byte, error) {
	resp, err := c.api.Decrypt(ctx, &pb.DecryptRequest{
		KeyId:          kekID,
		Ciphertext:     ciphertext,
		Algorithm:      pb.SymmetricEncryptionAlgorithm_AES_256_GCM,
		Iv:             iv,
		Tag:            tag,
		AssociatedData: associatedData,
	})
	if err != nil {
		return nil, refused("Decrypt", kekID, err)
	}
	if len(resp.GetPlaintext()) != len(ciphertext) {
		return nil, fmt.Errorf("hsmproxy: Decrypt under %s: the answer is not the plaintext of the ciphertext", kekID)
	}
	return resp.GetPlaintext(), nil
}

// Health asks the proxy whether its HSM is connected; nil means it serves.
func (c *Client) Health(ctx context.Context) error {
	resp, err := c.api.HealthCheck(ctx, &pb.HealthCheckRequest{})
	if err != nil {
		return refused("HealthCheck", "", err)
	}
	if resp.GetStatus() != pb.HealthCheckResponse_SERVING {
		return fmt.Errorf("hsmproxy: HealthCheck: %s", resp.GetStatus())
	}
	return nil
}

// Error is a call the proxy refused or did not answer. It names the operation and the key,
// never the data, so it can be logged.
type Error struct {
	Op    string
	KeyID string
	Err   error
}

func (e *Error) Error() string {
	if e.KeyID == "" {
		return fmt.Sprintf("hsmproxy: %s: %v", e.Op, e.Err)
	}
	return fmt.Sprintf("hsmproxy: %s with %s: %v", e.Op, e.KeyID, e.Err)
}

// Unwrap returns the gRPC status error, for status.Code.
func (e *Error) Unwrap() error { return e.Err }

func refused(op, keyID string, err error) error {
	return &Error{Op: op, KeyID: keyID, Err: err}
}
