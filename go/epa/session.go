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

package epa

import (
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/gematik/zero-lab/go/epa/vau"
)

// UserAgent is what the client sends as User-Agent and x-useragent: its client ID and its version in the
// format of A_22470-06, whatever version the binary was built with.
var UserAgent = clientID + "/" + headerVersion(ResolveVersion())

// ClientOption configures a Client in [NewClient].
type ClientOption func(*Client)

// WithTLSConfig sets how the aggregators' TLS certificates are verified: the ti profile's configuration,
// titls.TiVerifier's ClientConfig. The client works on a copy. It is required, as there is no default
// verification for an Aktensystem (TLSV-001).
func WithTLSConfig(config *tls.Config) ClientOption {
	return func(c *Client) {
		c.tlsConfig = config
	}
}

// WithClock sets the time sessions are opened and tokens and entitlements are dated at; the default is
// the system clock.
func WithClock(now func() time.Time) ClientOption {
	return func(c *Client) {
		c.now = now
	}
}

// WithTimeout sets the timeout of the HTTP client, overriding that of [WithHTTPClient].
func WithTimeout(timeout time.Duration) ClientOption {
	return func(c *Client) {
		c.Timeout = timeout
	}
}

// WithConnectTimeout bounds establishing the TCP connection to the Aktensystem, apart from [WithTimeout],
// which bounds the whole call including the answer. An Aktensystem that cannot be reached then fails after
// this time instead of after the whole call's. The TLS handshake is left out: its certificate check may fetch
// OCSP within titls' revocation timeout.
func WithConnectTimeout(timeout time.Duration) ClientOption {
	return func(c *Client) {
		c.ConnectTimeout = timeout
	}
}

// WithHTTPClient supplies the base HTTP client. The epa client layers the configuration of
// [WithTLSConfig] and its User-Agent onto a copy of it; when unset, a client with a default timeout is
// created.
func WithHTTPClient(client *http.Client) ClientOption {
	return func(c *Client) {
		c.HTTPClient = client
	}
}

const defaultHTTPTimeout = 5 * time.Second

// keepAlive is http.DefaultTransport's, for a transport that brings no dialer of its own.
const keepAlive = 30 * time.Second

func transportOrDefault(rt http.RoundTripper) http.RoundTripper {
	if rt == nil {
		return http.DefaultTransport
	}
	return rt
}

// transportWithTLS clones the base transport (or http.DefaultTransport when the base is nil or not a
// *http.Transport) and gives it tlsConfig, so the base client's own TLS settings never verify an
// aggregator and the chosen client is not changed. A connectTimeout above zero bounds the dial; zero keeps
// the base transport's.
func transportWithTLS(rt http.RoundTripper, tlsConfig *tls.Config, connectTimeout time.Duration) http.RoundTripper {
	base, ok := transportOrDefault(rt).(*http.Transport)
	if !ok {
		base = http.DefaultTransport.(*http.Transport)
	}
	t := base.Clone()
	t.TLSClientConfig = tlsConfig
	if connectTimeout > 0 {
		t.DialContext = dialWithin(t.DialContext, connectTimeout)
	}
	return t
}

// dialWithin bounds each dial of dial, or of a plain dialer when it is nil, by timeout. The deadline ends with
// the dial: net.Dial leaves an established connection alone when its context ends.
func dialWithin(dial func(ctx context.Context, network, addr string) (net.Conn, error), timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dial == nil {
		dial = (&net.Dialer{KeepAlive: keepAlive}).DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return dial(ctx, network, addr)
	}
}

// SecurityFunctions bundles the SMC-B identity used by the Session for
// signing, plus optional entitlement proof providers. The proof providers
// (ProvidePN, ProvideHCV, ProvidePoPP) are never called by Session methods;
// callers like the Proxy invoke them and pass the material to
// SetEntitlementPN/SetEntitlementPoPP.
type SecurityFunctions struct {
	// Identity signs the client attest and the entitlement JWT; nil means the session
	// can only reach the /information endpoints.
	Identity    Identity
	ProvidePN   ProvidePNFunc
	ProvideHCV  func(insurantID string) ([]byte, error)
	ProvidePoPP ProvidePoPPFunc
}

// Client is a cheap, pre-VAU handle to an aggregator. It owns the HTTP
// transport and identity material needed for both the unauthenticated
// /information endpoints and for opening a VAU session.
//
// Methods that hit /information endpoints (e.g. GetRecordStatus,
// GetConsentDecisionInformation) live on *Client and do NOT require an open
// VAU channel. Use OpenSession to upgrade to a *Session for VAU-bound calls.
type Client struct {
	Env               Env
	ProviderNumber    ProviderNumber
	BaseURL           string
	HTTPClient        *http.Client
	securityFunctions *SecurityFunctions
	tlsConfig         *tls.Config
	Timeout           time.Duration
	ConnectTimeout    time.Duration
	vauVerifier       vau.CertVerifier
	vauVerify         vau.VerifyMode
	now               func() time.Time
}

func (c *Client) clock() time.Time {
	if c.now == nil {
		return time.Now()
	}
	return c.now()
}

// WithVAUVerification checks the VAU's CertData and host keys with verifier when a
// channel opens: in warn mode the verdict is logged, in enforce mode a bad one fails
// the handshake. Without it the keys are used unchecked, with a warning.
func WithVAUVerification(verifier vau.CertVerifier, mode vau.VerifyMode) ClientOption {
	return func(c *Client) {
		c.vauVerifier = verifier
		c.vauVerify = mode
	}
}

// Session is a Client with an open VAU channel. Authorize must be called
// before VAU-bound operations like Entitle.
type Session struct {
	*Client
	VAUChannel *vau.Channel
	OpenedAt   time.Time
}

// Env is an ePA environment.
type Env string

// The ePA environments.
const (
	EnvDev  Env = "dev"
	EnvTest Env = "test"
	EnvRef  Env = "ref"
	EnvProd Env = "prod"
)

func (e Env) String() string {
	return string(e)
}

// EnvFromString parses an environment name; any other name is an error.
func EnvFromString(s string) (Env, error) {
	switch s {
	case "dev":
		return EnvDev, nil
	case "test":
		return EnvTest, nil
	case "ref":
		return EnvRef, nil
	case "prod":
		return EnvProd, nil
	default:
		return "", fmt.Errorf("unknown environment: %s", s)
	}
}

// ProviderNumber identifies an Aktensystem provider; its number is part of the host name.
type ProviderNumber int

// The providers of ePA für alle.
const (
	ProviderNumber1 ProviderNumber = 1
	ProviderNumber2 ProviderNumber = 2
	ProviderNumber3 ProviderNumber = 3
	ProviderNumber4 ProviderNumber = 4
)

// AllProviders lists the providers a Proxy talks to. ProviderNumber4 is left out until it works.
var AllProviders = []ProviderNumber{ProviderNumber1, ProviderNumber2, ProviderNumber3}

// vauEnv is the environment byte of a VAU message: production only in production.
func vauEnv(env Env) vau.Env {
	if env == EnvProd {
		return vau.EnvPU
	}
	return vau.EnvNonPU
}

// ResolveBaseURL is the base URL of a provider in env. It panics on an unknown environment.
func ResolveBaseURL(env Env, provider ProviderNumber) string {
	switch env {
	case EnvDev:
		return fmt.Sprintf("https://epa-as-%d.dev.epa4all.de", provider)
	case EnvTest:
		return fmt.Sprintf("https://epa-as-%d.test.epa4all.de", provider)
	case EnvRef:
		return fmt.Sprintf("https://epa-as-%d.ref.epa4all.de", provider)
	case EnvProd:
		return fmt.Sprintf("https://epa-as-%d.epa4all.de", provider)
	default:
		panic("unknown environment")
	}
}

// NewClient builds a Client for the given aggregator. It does not perform
// any network calls; the returned Client is ready to use for /information
// endpoints, and may be promoted to a *Session via OpenSession when a VAU
// channel is needed. Every request, the VAU's included, goes over TLS verified
// as [WithTLSConfig] says, which is required.
func NewClient(env Env, provider ProviderNumber, sf *SecurityFunctions, options ...ClientOption) (*Client, error) {
	client := &Client{
		Env:               env,
		ProviderNumber:    provider,
		securityFunctions: sf,
	}

	for _, option := range options {
		option(client)
	}
	if client.tlsConfig == nil {
		return nil, errors.New("no TLS verification configured for the Aktensystem: WithTLSConfig is required")
	}

	base := client.HTTPClient
	if base == nil {
		base = &http.Client{Timeout: defaultHTTPTimeout}
	}
	// layer the TLS configuration and User-Agent onto the chosen client without mutating the caller's
	decorated := *base
	decorated.Transport = &customTransport{t: transportWithTLS(base.Transport, client.tlsConfig.Clone(), client.ConnectTimeout)}
	decorated.CheckRedirect = refuseRedirect
	if client.Timeout > 0 {
		decorated.Timeout = client.Timeout
	} else if decorated.Timeout == 0 {
		decorated.Timeout = defaultHTTPTimeout
	}
	client.HTTPClient = &decorated

	client.BaseURL = ResolveBaseURL(env, provider)

	return client, nil
}

// ErrRedirect refuses a redirect from an Aktensystem: no interface of it answers with one outside the VAU, and
// one followed would send the request, its headers included, to wherever the answer points (servers.md rule 28,
// "Outbound responses").
var ErrRedirect = errors.New("the Aktensystem answered with a redirect")

func refuseRedirect(*http.Request, []*http.Request) error { return ErrRedirect }

// OpenSession performs the VAU handshake and returns a Session that can be
// Authorized for VAU-bound calls. The underlying Client (HTTP transport,
// identity) is shared with the returned Session via embedding.
func (c *Client) OpenSession() (*Session, error) {
	vauChannel, err := vau.OpenChannelContext(context.Background(), vau.ChannelConfig{
		BaseURL: c.BaseURL, Env: vauEnv(c.Env), HTTPClient: c.HTTPClient,
		Verifier: c.vauVerifier, Mode: c.vauVerify, Now: c.now,
	})
	if err != nil {
		return nil, err
	}

	return &Session{
		Client:     c,
		VAUChannel: vauChannel,
		OpenedAt:   c.clock(),
	}, nil
}

type customTransport struct {
	t http.RoundTripper
}

func (c *customTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Set("x-useragent", UserAgent)
	req.Header.Set("user-agent", UserAgent)
	return c.t.RoundTrip(req)
}

// Close releases idle HTTP connections held by the Client.
func (c *Client) Close() {
	c.HTTPClient.CloseIdleConnections()
}

// ErrorType is the error body of an Aktensystem; HTTPStatusCode comes from the response. Error names the status and
// an errorCode the ePA interfaces register, which tells a client a missing record from a missing entitlement or a
// locked account under the same status. Another errorCode and errorDetail are the Aktensystem's text: they stay in
// their fields for a host that reads them, since error text ends up in logs and answers (servers.md rule 14).
type ErrorType struct {
	HTTPStatusCode int    `json:"-"`
	ErrorCode      string `json:"errorCode"`
	ErrorDetail    string `json:"errorDetail,omitempty"`
}

func (e *ErrorType) Error() string {
	code := "no registered error code"
	if slices.Contains(registeredErrorCodes, e.ErrorCode) {
		code = e.ErrorCode
	}
	return fmt.Sprintf("Aktensystem answered http status %d: %s", e.HTTPStatusCode, code)
}

// registeredErrorCodes are the errorCode values of I_Authorization_Service, I_Entitlement_Management and
// I_Information_Service (gematik/ePA-Basic, ePA-3.1.3), from their examples and response tables, spelling as there.
var registeredErrorCodes = []string{
	"accessDenied", "authorizeRep", "blockedActorId", "hcvMissing", "internalError", "invalAuth", "invalidActorId",
	"invalidOid", "invalOid", "invalidToken", "invalToken", "invalRedir", "invalSignature", "locked",
	"malformedRequest", "noHealthRecord", "noMail", "noResource", "notEntitled", "paramExcpected",
	"representativeLimit", "requestMismatch", "resourceMismatch", "statusMismatch", "tokenReuse", "unregisteredDevice",
}

// maxResponseBytes bounds what is read of an Aktensystem's answer to the calls this client makes, which are small
// JSON documents; more is cut off and fails to decode.
const maxResponseBytes = 1 << 20

// decodeError is a JSON document from outside that did not decode. Its text names the document, never the input: the
// decoder's own message quotes member names and values (servers.md rule 14). The decoder's error stays reachable
// through errors.Is and errors.As, so a caller can still tell why.
type decodeError struct {
	what string
	err  error
}

func (e *decodeError) Error() string { return e.what + ": does not decode" }

func (e *decodeError) Unwrap() error { return e.err }

// parseHTTPError reads an Aktensystem's answer other than the expected status. A body that is no error document leaves
// only the status: it is not kept, so it cannot reach a log.
func parseHTTPError(resp *http.Response) error {
	defer resp.Body.Close()
	typedError := new(ErrorType)
	if err := json.UnmarshalRead(io.LimitReader(resp.Body, maxResponseBytes), typedError); err != nil {
		return &ErrorType{HTTPStatusCode: resp.StatusCode}
	}
	typedError.HTTPStatusCode = resp.StatusCode
	return typedError
}

// HealthCheck reports whether the VAU channel still answers GET /VAU-Status.
func (s *Session) HealthCheck() error {
	_, err := s.GetStatus()
	if err == nil {
		return nil
	}
	slog.Error("Health check failed", "error", err, "opened_at", s.OpenedAt, "base_url", s.BaseURL)
	return err
}

// GetStatus fetches /VAU-Status through the VAU channel.
func (s *Session) GetStatus() (*vau.Status, error) {
	req, err := http.NewRequest(http.MethodGet, "/VAU-Status", nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	req.Header.Set("x-useragent", UserAgent)

	resp, err := s.VAUChannel.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sending request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, parseHTTPError(resp)
	}

	status := new(vau.Status)
	if err := json.UnmarshalRead(io.LimitReader(resp.Body, maxResponseBytes), status); err != nil {
		return nil, &decodeError{what: "VAU-Status", err: err}
	}

	return status, nil
}
