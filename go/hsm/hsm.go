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

// Package hsm is a client of gematik's HSM proxy interface (gemSpec_ZETA A_28829) in the HTTP
// mapping its proto declares, as ti-hsm-pkcs11-sidecar of rust/ti-hsm-sidecar serves it
// (rust/ti-hsm-sidecar/docs/http-profile.md): AES-256-GCM key wrapping for a keychain, and
// ECDSA signing as a [crypto.Signer]. It needs net/http and encoding/json/v2 only.
//
// Its methods have the shapes of the consumers' small interfaces, so that a keychain takes a
// [*Client] as its unwrapper and wrapper without either module importing the other.
package hsm

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxResponse bounds what is read of an answer: the largest the interface gives is a
// certificate chain, and a public key or a signature is far below it.
const maxResponse = 1 << 20

// maxKeyIDLen is the profile's (HP-5).
const maxKeyIDLen = 128

// Config says how to reach the sidecar, in the modes of servers.md rule 29.
type Config struct {
	// URL is unix:///absolute/path for the socket inside the pod, https://host:port for the
	// sidecar's own TLS or mTLS, or http://host:port for plaintext the operator accepts.
	URL string
	// HTTPClient carries a TCP connection: for https://, its transport's TLS has the CA that
	// verifies the sidecar and, for mTLS, the client certificate by which the sidecar tells
	// components apart (A_28830). Required for https:// and http://; a Unix socket takes none,
	// the client dials the socket itself. Redirects are never followed.
	HTTPClient *http.Client
	// PlaintextAccepted is the operator's statement that the deployment protects a plaintext
	// TCP connection, loopback included, as the sidecar asks it of its own listener. Without it
	// an http:// URL is refused.
	PlaintextAccepted bool
	// CallTimeout bounds each call that has no context of its own, which is every
	// [crypto.Signer.Sign]. Zero means ten seconds.
	CallTimeout time.Duration
}

// Client is a connection to the sidecar, safe for concurrent use.
type Client struct {
	http    *http.Client
	base    string
	timeout time.Duration
	// own is the transport the client made for a Unix socket, the one it may close.
	own *http.Transport
}

// New checks config; the first call connects.
func New(config Config) (*Client, error) {
	u, err := url.Parse(config.URL)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("hsm: URL %q is not unix:///path, https://host:port or http://host:port", config.URL)
	}
	timeout := config.CallTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	c := &Client{timeout: timeout}
	switch u.Scheme {
	case "unix":
		if u.Host != "" || !strings.HasPrefix(u.Path, "/") {
			return nil, errors.New("hsm: a Unix socket URL is unix:///absolute/path")
		}
		if config.HTTPClient != nil || config.PlaintextAccepted {
			return nil, errors.New("hsm: a Unix socket takes no HTTP client and needs no acceptance")
		}
		path := u.Path
		c.own = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "unix", path)
			},
			// No proxy from the environment: the socket is the only peer.
			Proxy:              nil,
			DisableCompression: true,
			IdleConnTimeout:    90 * time.Second,
		}
		c.http = &http.Client{Transport: c.own, CheckRedirect: noRedirect}
		// The host names nothing; the sidecar on the socket answers whatever it says.
		c.base = "http://ti-hsm-sidecar"
		return c, nil
	case "https", "http":
		if u.Host == "" || u.Port() == "" || (u.Path != "" && u.Path != "/") {
			return nil, fmt.Errorf("hsm: URL %q is not %s://host:port", config.URL, u.Scheme)
		}
		if config.HTTPClient == nil {
			return nil, fmt.Errorf("hsm: %s:// needs the caller's HTTP client", u.Scheme)
		}
		if u.Scheme == "https" && config.PlaintextAccepted {
			return nil, errors.New("hsm: TLS and accepted plaintext exclude each other")
		}
		if u.Scheme == "http" && !config.PlaintextAccepted {
			return nil, fmt.Errorf("hsm: plaintext to %s needs TLS, or the operator's acceptance", u.Host)
		}
		// A copy, so that refusing redirects does not change the caller's client; the
		// transport, and with it the connections, stay shared.
		client := *config.HTTPClient
		client.CheckRedirect = noRedirect
		c.http = &client
		c.base = u.Scheme + "://" + u.Host
		return c, nil
	default:
		return nil, fmt.Errorf("hsm: URL %q is not unix:///path, https://host:port or http://host:port", config.URL)
	}
}

// The sidecar never redirects; one that did could send a key to be unwrapped elsewhere.
func noRedirect(*http.Request, []*http.Request) error {
	return errors.New("the HSM sidecar does not redirect")
}

// Close closes the idle connections of a Unix socket client; a caller's HTTP client stays the
// caller's to close.
func (c *Client) Close() error {
	if c.own != nil {
		c.own.CloseIdleConnections()
	}
	return nil
}

// addressable is HP-5: a key_id the sidecar can serve, which a path takes without escaping.
func addressable(keyID string) bool {
	if keyID == "" || len(keyID) > maxKeyIDLen {
		return false
	}
	for _, b := range []byte(keyID) {
		switch {
		case 'a' <= b && b <= 'z', 'A' <= b && b <= 'Z', '0' <= b && b <= '9':
		case b == '-' || b == '.' || b == '_' || b == '~':
		default:
			return false
		}
	}
	return true
}

type encryptRequest struct {
	KeyID          string `json:"keyId"`
	Plaintext      []byte `json:"plaintext"`
	Algorithm      string `json:"algorithm"`
	AssociatedData []byte `json:"associatedData"`
}

type encryptResponse struct {
	Ciphertext []byte `json:"ciphertext"`
	IV         []byte `json:"iv"`
	Tag        []byte `json:"tag"`
}

type decryptRequest struct {
	KeyID          string `json:"keyId"`
	Ciphertext     []byte `json:"ciphertext"`
	Algorithm      string `json:"algorithm"`
	IV             []byte `json:"iv"`
	Tag            []byte `json:"tag"`
	AssociatedData []byte `json:"associatedData"`
}

type decryptResponse struct {
	Plaintext []byte `json:"plaintext"`
}

type healthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	HSMInfo string `json:"hsmInfo"`
}

// rpcStatus is a refusal, a google.rpc.Status (HP-4).
type rpcStatus struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// servable refuses a key_id the sidecar cannot serve before anything is sent, so that none
// reaches a path it could leave.
func servable(op, keyID string) error {
	if addressable(keyID) {
		return nil
	}
	return &Error{Op: op, KeyID: keyID, Err: errors.New("a key_id is 1 to 128 of A-Z, a-z, 0-9, '-', '.', '_' and '~'")}
}

// call sends in, if any, as the body of method path and reads the answer into out.
func (c *Client) call(ctx context.Context, op, keyID, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		encoded, err := json.Marshal(in)
		if err != nil {
			return &Error{Op: op, KeyID: keyID, Err: err}
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return &Error{Op: op, KeyID: keyID, Err: err}
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return &Error{Op: op, KeyID: keyID, Err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	read, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return &Error{Op: op, KeyID: keyID, HTTPStatus: resp.StatusCode, Err: err}
	}
	if len(read) > maxResponse {
		return &Error{Op: op, KeyID: keyID, HTTPStatus: resp.StatusCode, Err: fmt.Errorf("an answer over %d bytes", maxResponse)}
	}
	if media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || media != "application/json" {
		return &Error{Op: op, KeyID: keyID, HTTPStatus: resp.StatusCode, Err: errors.New("the answer is not application/json")}
	}
	if resp.StatusCode != http.StatusOK {
		var status rpcStatus
		if err := json.Unmarshal(read, &status); err != nil {
			return &Error{Op: op, KeyID: keyID, HTTPStatus: resp.StatusCode, Err: errors.New("the refusal is not a google.rpc.Status")}
		}
		return &Error{Op: op, KeyID: keyID, HTTPStatus: resp.StatusCode, Code: status.Code, Message: status.Message}
	}
	if err := json.Unmarshal(read, out); err != nil {
		return &Error{Op: op, KeyID: keyID, HTTPStatus: resp.StatusCode, Err: fmt.Errorf("the answer is not the operation's: %w", err)}
	}
	return nil
}

// Wrap encrypts plaintext under the key kekID with AES-256-GCM, binding associatedData; the
// sidecar chooses the IV. This is a keychain's wrapper.
func (c *Client) Wrap(ctx context.Context, kekID string, plaintext, associatedData []byte) (iv, ciphertext, tag []byte, err error) {
	if err := servable("Encrypt", kekID); err != nil {
		return nil, nil, nil, err
	}
	var resp encryptResponse
	err = c.call(ctx, "Encrypt", kekID, http.MethodPost, "/v1/encrypt", encryptRequest{
		KeyID:          kekID,
		Plaintext:      plaintext,
		Algorithm:      "AES_256_GCM",
		AssociatedData: associatedData,
	}, &resp)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(resp.IV) != 12 || len(resp.Tag) != 16 || len(resp.Ciphertext) != len(plaintext) {
		return nil, nil, nil, fmt.Errorf("hsm: Encrypt with %s: the answer is not AES-256-GCM of the plaintext", kekID)
	}
	return resp.IV, resp.Ciphertext, resp.Tag, nil
}

// Unwrap decrypts what [Client.Wrap] made under kekID, and fails if associatedData is not the
// one bound. This is a keychain's unwrapper; the plaintext is the caller's, to clear.
func (c *Client) Unwrap(ctx context.Context, kekID string, iv, ciphertext, tag, associatedData []byte) ([]byte, error) {
	if err := servable("Decrypt", kekID); err != nil {
		return nil, err
	}
	var resp decryptResponse
	err := c.call(ctx, "Decrypt", kekID, http.MethodPost, "/v1/decrypt", decryptRequest{
		KeyID:          kekID,
		Ciphertext:     ciphertext,
		Algorithm:      "AES_256_GCM",
		IV:             iv,
		Tag:            tag,
		AssociatedData: associatedData,
	}, &resp)
	if err != nil {
		return nil, err
	}
	if len(resp.Plaintext) != len(ciphertext) {
		return nil, fmt.Errorf("hsm: Decrypt with %s: the answer is not the plaintext of the ciphertext", kekID)
	}
	return resp.Plaintext, nil
}

// Health asks the sidecar whether its HSM answers; nil means it serves.
func (c *Client) Health(ctx context.Context) error {
	var resp healthResponse
	if err := c.call(ctx, "HealthCheck", "", http.MethodGet, "/v1/health", nil, &resp); err != nil {
		return err
	}
	if resp.Status != "SERVING" {
		return &Error{Op: "HealthCheck", HTTPStatus: http.StatusOK, Err: fmt.Errorf("the sidecar is %q", resp.Status)}
	}
	return nil
}

// Error is a call the sidecar refused or did not answer. It names the operation and the key,
// never the data, so it can be logged.
type Error struct {
	Op    string
	KeyID string
	// HTTPStatus is the answer's status, 0 if none came.
	HTTPStatus int
	// Code is the google.rpc.Code of a refusal (3 INVALID_ARGUMENT, 7 PERMISSION_DENIED, …),
	// 0 if the answer carried none.
	Code int
	// Message is the refusal's, which the sidecar writes without data of the request.
	Message string
	// Err is what failed on the client's side, if anything did.
	Err error
}

func (e *Error) Error() string {
	what := fmt.Sprintf("refused with code %d (HTTP %d): %s", e.Code, e.HTTPStatus, e.Message)
	if e.Err != nil {
		what = e.Err.Error()
	}
	if e.KeyID == "" {
		return fmt.Sprintf("hsm: %s: %s", e.Op, what)
	}
	return fmt.Sprintf("hsm: %s with %s: %s", e.Op, e.KeyID, what)
}

// Unwrap returns the client's failure, if any.
func (e *Error) Unwrap() error { return e.Err }
