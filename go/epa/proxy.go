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
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/gematik/zero-lab/go/httpguard"

	"github.com/gematik/zero-lab/go/epa/ti"
	"github.com/gematik/zero-lab/go/epa/vau"
)

// ProvidersError is one provider's failure, as the proxy answers it in JSON.
type ProvidersError struct {
	Code           string         `json:"error"`
	Description    string         `json:"error_description"`
	ProviderNumber ProviderNumber `json:"provider"`
}

func (e *ProvidersError) Error() string {
	return fmt.Sprintf("provider %d: %s: %s", e.ProviderNumber, e.Code, e.Description)
}

// MultiProviderError collects why no provider could serve a record.
type MultiProviderError struct {
	Errors []ProvidersError `json:"errors"`
}

func (e *MultiProviderError) Error() string {
	var errStrings []string
	for _, err := range e.Errors {
		errStrings = append(errStrings, err.Error())
	}
	return "multiple provider errors: " + strings.Join(errStrings, "; ")
}

// Proxy serves an HTTP API over one VAU session per provider, opened on demand.
type Proxy struct {
	Env            Env
	config         *ProxyConfig
	Authenticator  Authenticator
	mux            *http.ServeMux
	sessionManager *sessionManager
	statusGuard    *statusGuard
	records        map[string]PatientRecordMetadata
	recordsLock    sync.RWMutex
	now            func() time.Time
	// maxRequestBytes bounds a forwarded body.
	maxRequestBytes int64
}

// ProxyConfig configures a Proxy. It comes from the configuration file, and [ProxyConfig.Init]
// or [NewProxyWithSecurityFunctions] fills in the identity.
type ProxyConfig struct {
	BaseDir string `yaml:"-"`
	Name    string `yaml:"name"`
	Env     Env    `yaml:"env"`
	// Timeout bounds a whole call to an Aktensystem, the answer included; it has to fit the largest document.
	Timeout time.Duration `yaml:"timeout"`
	// ConnectTimeout bounds establishing the TCP connection to an Aktensystem, so that one that cannot be
	// reached fails long before Timeout; 0 means [DefaultConnectTimeout].
	ConnectTimeout time.Duration `yaml:"connect_timeout"`
	// MaxRequestBytes bounds a body the proxy forwards; 0 means [DefaultMaxRequestBytes].
	MaxRequestBytes int64 `yaml:"max_request_bytes"`

	// SMC-B identity, loaded and used by the `ti` tool: a PKCS#12 (authn_p12_path, its
	// password in the file authn_p12_password_path names, default 00), a PEM cert+key
	// pair (authn_cert_path + authn_key_path), or a card at the Konnektor (authn_card,
	// with authn_connector naming the .kon configuration, else the selected one).
	// authn_p12_password passes the password itself and is kept for old configurations;
	// prefer the file, which stays out of the process list.
	AuthnP12Path         string `yaml:"authn_p12_path"`
	AuthnP12PasswordPath string `yaml:"authn_p12_password_path"`
	AuthnP12Password     string `yaml:"authn_p12_password"`
	AuthnCertPath        string `yaml:"authn_cert_path"`
	AuthnKeyPath         string `yaml:"authn_key_path"`
	AuthnCard            string `yaml:"authn_card"`
	AuthnConnector       string `yaml:"authn_connector"`

	// VAUCertVerify is what to do with the verdict on the VAU's certificates and host
	// keys: warn (default) logs it, enforce fails the handshake on a bad one, off skips
	// the check.
	VAUCertVerify string `yaml:"vau_cert_verify"`

	VsdmHmacKeyHex string `yaml:"vsdm_hmac_key_hex"`
	VsdmHmacKeyID  string `yaml:"vsdm_hmac_key_id"`

	SecurityFunctions *SecurityFunctions `yaml:"-"`
	// Authenticator answers the IDP-Dienst's challenges; Init sets it up over the
	// identity, callers of NewProxyWithSecurityFunctions bring their own.
	Authenticator Authenticator `yaml:"-"`
	// TI is the tool; nil means `ti` on the PATH.
	TI *ti.Binary `yaml:"-"`

	// TLSConfig verifies the Aktensysteme under the ti profile: titls.TiVerifier's ClientConfig
	// over the verified TSL. Required; a proxy without it is not built (TLSV-001).
	TLSConfig *tls.Config `yaml:"-"`
	// Clock is the time sessions, entitlements and status results are dated and judged at; nil means the
	// system clock.
	Clock func() time.Time `yaml:"-"`

	vauVerifier vau.CertVerifier
}

// identitySource is the `ti` identity the configuration names.
func (pc *ProxyConfig) identitySource() ti.IdentitySource {
	source := ti.IdentitySource{
		P12Password: pc.AuthnP12Password,
		Card:        pc.AuthnCard,
		Connector:   pc.AuthnConnector,
	}
	if pc.AuthnP12Path != "" {
		source.P12Path = resolvePath(pc.BaseDir, pc.AuthnP12Path)
	}
	if pc.AuthnP12PasswordPath != "" {
		source.P12PasswordPath = resolvePath(pc.BaseDir, pc.AuthnP12PasswordPath)
	}
	if pc.AuthnCertPath != "" {
		source.CertPath = resolvePath(pc.BaseDir, pc.AuthnCertPath)
	}
	if pc.AuthnKeyPath != "" {
		source.KeyPath = resolvePath(pc.BaseDir, pc.AuthnKeyPath)
	}
	return source
}

// VAUVerification is the client option carrying the configured VAU certificate check,
// for callers that build clients themselves (the probe).
func (pc *ProxyConfig) VAUVerification() ClientOption {
	return WithVAUVerification(pc.vauVerifier, pc.vauVerifyMode())
}

// vauVerifyMode is the configured mode, warn by default.
func (pc *ProxyConfig) vauVerifyMode() vau.VerifyMode {
	switch pc.VAUCertVerify {
	case "off":
		return vau.VerifyOff
	case "enforce":
		return vau.VerifyEnforce
	default:
		return vau.VerifyWarn
	}
}

// Init loads the SMC-B identity through the ti tool and sets SecurityFunctions, Authenticator
// and the VAU verifier from it.
func (pc *ProxyConfig) Init() error {
	provideHCV := func(_ string) ([]byte, error) {
		return CalculateHCV("19981123", "Berliner Straße")
	}

	vsdmHMACKey := pc.VsdmHmacKeyHex
	vsdmHMACKeyID := pc.VsdmHmacKeyID
	slog.Debug("Using VSDM HMAC Key", "key", "***", "kid", vsdmHMACKeyID)
	proofOfAuditEvidenceFunc, err := CalculatePNv2(
		vsdmHMACKey,
		vsdmHMACKeyID,
		provideHCV,
	)
	if err != nil {
		return fmt.Errorf("failed to create ProofOfAuditEvidenceFunc: %w", err)
	}

	// The SMC-B identity lives with the ti tool; this process only learns the
	// certificate.
	runner := pc.TI
	if runner == nil {
		runner, err = ti.NewBinary("")
		if err != nil {
			return err
		}
	}
	ctx := context.Background()
	version, err := runner.Version(ctx)
	if err != nil {
		return fmt.Errorf("ti at %s: %w", runner.Path, err)
	}
	slog.Debug("Using ti", "path", runner.Path, "version", version.Version)

	source := pc.identitySource()
	slog.Debug("Loading SMC-B identity", "source", source.String())
	identity, err := ti.NewIdentity(ctx, runner, source)
	if err != nil {
		return fmt.Errorf("failed to load SMC-B identity: %w", err)
	}
	slog.Info("Successfully loaded SMC-B certificate", "subject", identity.CommonName(), "telematik_id", identity.TelematikID(), "curve", identity.Curve())

	pc.SecurityFunctions = SecurityFunctionsFromIdentity(identity, provideHCV, proofOfAuditEvidenceFunc)
	pc.Authenticator = &ti.Authenticator{Runner: runner, Source: source, Env: IDPEnvironment(pc.Env)}
	if pc.vauVerifyMode() != vau.VerifyOff {
		pc.vauVerifier = &ti.Verifier{Runner: runner}
	}

	return nil
}

// PatientRecordMetadata is the proxy's cached knowledge of a record: its provider and, once
// entitled, when and until when; EntitledAt stays zero when entitling failed, and ValidTo
// on the VSDM path, whose answer has no body.
type PatientRecordMetadata struct {
	InsurantID string
	Provider   ProviderNumber
	EntitledAt time.Time
	ValidTo    time.Time
}

func resolvePath(baseDir, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(baseDir, path)
}

// IDPEnvironment is the TI environment whose IDP-Dienst serves the ePA environment,
// as `ti idpd authenticate --env` takes it: dev shares the reference IDP.
func IDPEnvironment(env Env) string {
	switch env {
	case EnvTest:
		return "test"
	case EnvProd:
		return "prod"
	default:
		return "ref"
	}
}

// NewProxyWithSecurityFunctions builds a Proxy from a pre-assembled
// SecurityFunctions and Authenticator, skipping ProxyConfig.Init() (which loads
// the identity through the ti tool and assembles a VSDM-HMAC ProvidePN). Use
// this from callers that bring their own identity backend.
//
// ProvidePN / ProvideHCV may be left nil on sf when the caller is only
// interested in /information endpoints and the VAU handshake; VAU-bound calls
// that need entitlement will fail at the first call with a clear error from
// the consuming code. When sf.ProvidePoPP is set, the proxy entitles via the
// PoPP token path and ignores ProvidePN/ProvideHCV. The VAU's certificates are
// not verified on this path; the aggregators' TLS certificates are, as
// tlsConfig says (see [ProxyConfig.TLSConfig]).
func NewProxyWithSecurityFunctions(env Env, sf *SecurityFunctions, authenticator Authenticator, name string, timeout time.Duration, tlsConfig *tls.Config) (*Proxy, error) {
	if sf == nil {
		return nil, errors.New("SecurityFunctions is required")
	}
	if authenticator == nil {
		return nil, errors.New("Authenticator is required")
	}
	return NewProxy(&ProxyConfig{
		Env:               env,
		Name:              name,
		Timeout:           timeout,
		SecurityFunctions: sf,
		Authenticator:     authenticator,
		TLSConfig:         tlsConfig,
		VAUCertVerify:     "off",
	})
}

// NewProxy builds a Proxy and its routes from a configuration whose identity is loaded. It
// starts a goroutine per provider that watches the session health.
func NewProxy(config *ProxyConfig) (*Proxy, error) {
	if config.SecurityFunctions == nil || config.Authenticator == nil {
		return nil, fmt.Errorf("proxy %q: identity not loaded (ProxyConfig.Init)", config.Name)
	}
	if config.TLSConfig == nil {
		return nil, fmt.Errorf("proxy %q: no TLS verification configured for the Aktensysteme (ProxyConfig.TLSConfig)", config.Name)
	}
	if config.MaxRequestBytes < 0 {
		return nil, fmt.Errorf("proxy %q: max_request_bytes is negative", config.Name)
	}
	p := &Proxy{
		Env:             config.Env,
		config:          config,
		Authenticator:   config.Authenticator,
		mux:             http.NewServeMux(),
		records:         make(map[string]PatientRecordMetadata),
		recordsLock:     sync.RWMutex{},
		now:             config.Clock,
		maxRequestBytes: cmp.Or(config.MaxRequestBytes, DefaultMaxRequestBytes),
	}
	if p.now == nil {
		p.now = time.Now
	}

	p.sessionManager = &sessionManager{
		env:               p.Env,
		timeout:           config.Timeout,
		connectTimeout:    cmp.Or(config.ConnectTimeout, DefaultConnectTimeout),
		securityFunctions: config.SecurityFunctions,
		authenticator:     p.Authenticator,
		tlsConfig:         config.TLSConfig,
		vauVerifier:       config.vauVerifier,
		vauVerify:         config.vauVerifyMode(),
		sessions:          make(map[ProviderNumber]*Session),
		now:               p.now,
	}

	p.statusGuard = newStatusGuard(AllProviders, p.checkProviderStatus, p.now)

	for _, providerNumber := range AllProviders {
		go p.sessionManager.WatchSession(providerNumber)
	}

	p.registerRoutes()
	return p, nil
}

// registerRoutes mounts the proxy's API. Each route takes its declared methods only; the mux answers any other
// with 405 and Allow.
func (p *Proxy) registerRoutes() {
	p.mux.Handle("GET /providers", http.HandlerFunc(p.GetProviders))
	for _, method := range forwardMethods {
		p.mux.Handle(method+" /providers/{providerNumber}/vau/{path...}", http.HandlerFunc(p.HandleForwardToVAUProvider))
		p.mux.Handle(method+" /providers/{providerNumber}/{path...}", http.HandlerFunc(p.HandleForwardToProvider))
		p.mux.Handle(method+" /insurants/{insurantID}/vau/{path...}", http.HandlerFunc(p.HandleForwardToVAUInsurant))
	}

	p.mux.Handle("GET /insurants", http.HandlerFunc(p.GetInsurants))
	p.mux.Handle("GET /insurants/{insurantID}", http.HandlerFunc(p.HandleInsurantInfo))
	p.mux.Handle("POST /insurants/{insurantID}/entitlement", http.HandlerFunc(p.HandleEntitleInsurant))

	p.mux.Handle("GET /info", http.HandlerFunc(p.HandleProxyInfo))

	// aggregated VAU/session status of all providers
	p.mux.Handle("GET /status", http.HandlerFunc(p.HandleProxyStatus))
}

// forwardMethods are the methods the forwarding routes take: those of the Aktensystem's interfaces.
var forwardMethods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete}

// DefaultConnectTimeout bounds the TCP connection to an Aktensystem unless connect_timeout says otherwise;
// inside the TI VPN a connection is made in well under a second.
const DefaultConnectTimeout = 3 * time.Second

// DefaultMaxRequestBytes bounds a forwarded body when the configuration names no limit: one document of the
// largest size an Aktensystem takes (A_14937, 25 MiB without transport encoding), base64-encoded as it travels
// inline, and 1 MiB for the message around it. A submission of several documents up to the 250 MiB package limit
// needs a larger [ProxyConfig.MaxRequestBytes]; the proxy holds each body whole in memory while the VAU encrypts it.
const DefaultMaxRequestBytes = (maxDocumentBytes+2)/3*4 + 1<<20

const maxDocumentBytes = 25 << 20

// relayedHeaderNames are the Aktensystem's response headers a client gets. The rest stay behind: cookies, the
// names of its servers, and caching or security policy meant for its own clients.
var relayedHeaderNames = []string{
	"Content-Disposition",
	"Content-Encoding",
	"Content-Language",
	"Content-Type",
	"Etag",
	"Last-Modified",
	"Retry-After",
	"X-Request-Id",
}

func relayHeaders(dst, src http.Header) {
	for _, name := range relayedHeaderNames {
		for _, v := range src.Values(name) {
			dst.Add(name, v)
		}
	}
}

// readBody reads r's body within the proxy's limit, before any session is touched: a declared length above it
// is refused before anything is read, and a body of unknown length is cut off at it.
func (p *Proxy) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.ContentLength > p.maxRequestBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "request_too_large", "the body exceeds the proxy's limit")
		return nil, false
	}
	if r.Body == nil {
		return nil, true
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, p.maxRequestBytes))
	if err != nil {
		if tooLarge := new(http.MaxBytesError); errors.As(err, &tooLarge) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "request_too_large", "the body exceeds the proxy's limit")
			return nil, false
		}
		slog.Warn("Failed to read the request body", "error", err)
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "the body could not be read")
		return nil, false
	}
	return body, true
}

// forwardedTarget is what of r's target the proxy passes on: the path after prefix as received, and the query
// parsed strictly and encoded anew. Decoding the path would turn an encoded '?' or '#' into the inner request's
// query or fragment; the query a client sent is checked, and what is forwarded is what was checked.
func forwardedTarget(w http.ResponseWriter, r *http.Request, prefix string) (path, query string, ok bool) {
	path, found := strings.CutPrefix(r.URL.EscapedPath(), prefix)
	if !found || httpguard.CheckPath(path) != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "the path is not canonical")
		return "", "", false
	}
	values, err := httpguard.Query(r.URL.RawQuery)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "a query parameter is repeated or malformed")
		return "", "", false
	}
	return path, values.Encode(), true
}

// HandleForwardToProvider forwards a request outside the VAU to the provider in the path.
func (p *Proxy) HandleForwardToProvider(w http.ResponseWriter, r *http.Request) {
	provider, ok := providerOf(r)
	if !ok {
		http.Error(w, "unknown provider", http.StatusNotFound)
		return
	}
	path, query, ok := forwardedTarget(w, r, "/providers/"+r.PathValue("providerNumber"))
	if !ok {
		return
	}
	body, ok := p.readBody(w, r)
	if !ok {
		return
	}

	session, err := p.sessionManager.GetSession(provider)
	if err != nil {
		slog.Error("Failed to get session", "provider", provider, "error", err)
		http.Error(w, "the provider is not available", http.StatusBadGateway)
		return
	}

	target, err := providerURL(session.BaseURL, path)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "the path is not canonical")
		return
	}
	r2, err := http.NewRequest(r.Method, target, bytes.NewReader(body)) //nolint:gosec // the host is one of AllProviders (providerOf), and providerURL keeps the path canonical and below its base URL
	if err != nil {
		slog.Error("Failed to create request", "error", err)
		http.Error(w, "failed to create request", http.StatusInternalServerError)
		return
	}
	r2.URL.RawQuery = query

	copyAndPrepareHeaders(r.Header, r2.Header)

	slog.Info("Forwarding request to provider", "method", r2.Method, "path", r2.URL.Path, "provider", provider)

	resp, err := session.HTTPClient.Do(r2) //nolint:gosec // the host is one of AllProviders (providerOf), and providerURL lets the request pick the path only
	if err != nil {
		slog.Error("Failed to forward request", "provider", provider, "error", err)
		http.Error(w, "failed to forward the request", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	relayHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	if _, err := io.Copy(w, resp.Body); err != nil {
		slog.Error("Failed to write forwarded response", "error", err)
	}
}

// HandleForwardToVAUProvider forwards a request into the VAU of the provider in the path.
func (p *Proxy) HandleForwardToVAUProvider(w http.ResponseWriter, r *http.Request) {
	provider, ok := providerOf(r)
	if !ok {
		http.Error(w, "unknown provider", http.StatusNotFound)
		return
	}

	path, query, ok := forwardedTarget(w, r, "/providers/"+r.PathValue("providerNumber")+"/vau")
	if !ok {
		return
	}
	body, ok := p.readBody(w, r)
	if !ok {
		return
	}
	p.forwardToVAU(w, r, provider, "", path, query, body)
}

// errLeavesProvider refuses a forwarded path that would not stay below the provider's base URL.
var errLeavesProvider = errors.New("the path leaves the provider")

// providerURL is the escaped, canonical path below the provider's base URL. The request picks the path only:
// it is refused, not cleaned, when it is not canonical, and whatever it holds, the host stays the provider's.
func providerURL(baseURL, path string) (string, error) {
	if err := httpguard.CheckPath(path); err != nil {
		return "", err
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	target := base.JoinPath(path)
	if target.Scheme != base.Scheme || target.Host != base.Host || target.User != nil {
		return "", errLeavesProvider
	}
	if basePath := base.EscapedPath(); basePath != "" && !httpguard.HasPrefix(target.EscapedPath(), basePath) {
		return "", errLeavesProvider
	}
	return target.String(), nil
}

// providerOf is the provider the request's path names, if it is one of [AllProviders]. A number taken as it
// comes would pick the host the proxy runs a VAU handshake and an SMC-B login at.
func providerOf(r *http.Request) (ProviderNumber, bool) {
	num, err := strconv.Atoi(r.PathValue("providerNumber"))
	if err != nil {
		return 0, false
	}
	provider := ProviderNumber(num)
	return provider, slices.Contains(AllProviders, provider)
}

// proxyBlockedHeaderNames are client headers the Aktensystem never sees: credentials, proxy headers, and the
// method-override headers, which would let a request reach a route under a method it did not declare.
var proxyBlockedHeaderNames = []string{
	"authorization",
	"via",
	"x-forwarded-host",
	"x-forwarded-for",
	"x-http-method",
	"x-http-method-override",
	"x-method-override",
}

// forwardToVAU sends the request into the VAU with path and query as forwardedTarget made them. The inner
// request is framed by the length of body (RFC 9112 Section 6.3), never by the client's framing: a chunked body
// forwarded as is would leave the Aktensystem to guess where the request ends.
func (p *Proxy) forwardToVAU(w http.ResponseWriter, r *http.Request, providerNumber ProviderNumber, insurantID, path, query string, body []byte) {
	session, err := p.sessionManager.GetSession(providerNumber)
	if err != nil {
		slog.Error("Failed to get session", "provider", providerNumber, "error", err)
		http.Error(w, "the provider is not available", http.StatusBadGateway)
		return
	}

	r2, err := http.NewRequest(r.Method, path, bytes.NewReader(body)) //nolint:gosec // the path only travels inside the VAU channel, which posts to its own ChannelURL and nowhere else
	if err != nil {
		slog.Error("Failed to create request", "error", err)
		http.Error(w, "failed to create request", http.StatusInternalServerError)
		return
	}

	r2.URL.RawQuery = query
	r2.Host = session.VAUChannel.ChannelURL.Host

	copyAndPrepareHeaders(r.Header, r2.Header)

	if insurantID != "" {
		r2.Header.Set("x-insurantid", insurantID)
	}

	if r2.Header.Get("x-request-id") == "" {
		// set request id to uuid4
		r2.Header.Set("x-request-id", uuid.NewV4().String())
	}

	slog.Info("Forwarding request to VAU", "method", r2.Method, "path", r2.URL.Path, "provider", providerNumber)

	resp, err := session.VAUChannel.Do(r2)
	if err != nil {
		slog.Error("Failed to forward request", "provider", providerNumber, "error", err)
		http.Error(w, "failed to forward the request", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	relayHeaders(w.Header(), resp.Header)

	slog.Info("Got forwarded request response", "method", r2.Method, "path", r2.URL.Path, "status", resp.StatusCode)

	w.WriteHeader(resp.StatusCode)

	if _, err := io.Copy(w, resp.Body); err != nil {
		slog.Error("Failed to write forwarded response", "error", err)
	}
}

// ServeHTTP checks the path as received before any route matches it: the mux would otherwise clean a dot
// segment or decode an escape into a route the client did not name.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := httpguard.Path(r); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "the path is not canonical")
		return
	}
	p.mux.ServeHTTP(w, r)
}

// Close closes the proxy's sessions.
func (p *Proxy) Close() {
	p.sessionManager.Close()
}

// entitle registers an entitlement for the insurant on the given session,
// choosing the proof source from the configured SecurityFunctions: a PoPP
// token when ProvidePoPP is set, otherwise the VSDM Prüfziffer. Returns the
// entitlement's validTo, zero on the VSDM path whose response has no body.
func (p *Proxy) entitle(session *Session, insurantID string) (time.Time, error) {
	sf := p.config.SecurityFunctions
	if sf == nil {
		return time.Time{}, errors.New("no security functions configured")
	}

	if sf.ProvidePoPP != nil {
		poppToken, err := sf.ProvidePoPP(insurantID)
		if err != nil {
			return time.Time{}, fmt.Errorf("getting PoPP token: %w", err)
		}
		return session.SetEntitlementPoPP(insurantID, poppToken)
	}

	if sf.ProvidePN == nil || sf.ProvideHCV == nil {
		return time.Time{}, errors.New("no entitlement proof configured: set ProvidePoPP or ProvidePN+ProvideHCV")
	}

	auditEvidence, err := sf.ProvidePN(insurantID, p.now())
	if err != nil {
		return time.Time{}, fmt.Errorf("getting proof of audit evidence: %w", err)
	}

	hcv, err := sf.ProvideHCV(insurantID)
	if err != nil {
		return time.Time{}, fmt.Errorf("getting HCV: %w", err)
	}

	if err := session.SetEntitlementPN(insurantID, auditEvidence, hcv); err != nil {
		return time.Time{}, err
	}

	return time.Time{}, nil
}

// findRecordProvider asks all providers in parallel which one holds the
// record for the given insurant. It performs no entitlement and touches no
// cache; callers must not rely on any lock being held.
func (p *Proxy) findRecordProvider(insurantID string) (*Session, *MultiProviderError) {
	type result struct {
		provider ProviderNumber
		found    bool
		session  *Session
		err      error
	}

	results := make(chan result, len(AllProviders))

	for _, provider := range AllProviders {
		go func(provider ProviderNumber) {
			slog.Info("Checking record status", "provider", provider)
			session, err := p.sessionManager.GetSession(provider)
			if err != nil {
				results <- result{provider: provider, err: err}
				return
			}
			found, err := session.GetRecordStatus(insurantID)
			results <- result{provider: provider, found: found, session: session, err: err}
		}(provider)
	}

	multiProviderError := &MultiProviderError{
		Errors: make([]ProvidersError, 0, len(AllProviders)),
	}

	for range AllProviders {
		r := <-results
		if r.err != nil {
			multiProviderError.Errors = append(multiProviderError.Errors, ProvidersError{
				Code:           "provider_error",
				Description:    r.err.Error(),
				ProviderNumber: r.provider,
			})
			slog.Error("Failed to get record status", "provider", r.provider, "error", r.err)
			continue
		}
		if !r.found {
			slog.Info("Record not found", "provider", r.provider)
			multiProviderError.Errors = append(multiProviderError.Errors, ProvidersError{
				Code:           "record_not_found",
				Description:    "record not found",
				ProviderNumber: r.provider,
			})
			continue
		}
		// A record lives at one Aktensystem, so the providers still out are not waited for; their goroutines
		// finish into the buffered channel.
		slog.Info("Record found", "provider", r.provider)
		return r.session, nil
	}
	return nil, multiProviderError
}

func (p *Proxy) findAndCacheRecord(insurantID string) (*PatientRecordMetadata, error) {
	p.recordsLock.RLock()
	rm, ok := p.records[insurantID]
	p.recordsLock.RUnlock()
	if ok {
		return &rm, nil
	}

	session, multiErr := p.findRecordProvider(insurantID)
	if multiErr != nil {
		return nil, multiErr
	}

	rm = PatientRecordMetadata{
		InsurantID: insurantID,
		Provider:   session.ProviderNumber,
	}
	if validTo, err := p.entitle(session, insurantID); err != nil {
		slog.Error("Failed to entitle", "provider", session.ProviderNumber, "error", err)
	} else {
		rm.EntitledAt = p.now()
		rm.ValidTo = validTo
	}

	p.recordsLock.Lock()
	p.records[insurantID] = rm
	p.recordsLock.Unlock()

	return &rm, nil
}

// HandleForwardToVAUInsurant forwards a request into the VAU of the provider that holds the
// record of the insurant in the path, entitling on the first request.
func (p *Proxy) HandleForwardToVAUInsurant(w http.ResponseWriter, r *http.Request) {
	insurantID := r.PathValue("insurantID")
	if !kvnrRegexp.MatchString(insurantID) {
		writeJSONError(w, http.StatusBadRequest, "invalid_kvnr", "KVNR must be an uppercase letter followed by 9 digits")
		return
	}
	path, query, ok := forwardedTarget(w, r, "/insurants/"+insurantID+"/vau")
	if !ok {
		return
	}
	body, ok := p.readBody(w, r)
	if !ok {
		return
	}
	rm, err := p.findAndCacheRecord(insurantID)
	if err != nil {
		slog.Error("Failed to find record", "error", err)
		mperr := &MultiProviderError{}
		if errors.As(err, &mperr) {
			writeJSON(w, http.StatusBadGateway, mperr)
			return
		}
		http.Error(w, fmt.Sprintf("failed to find record: %v", err), http.StatusBadGateway)
		return
	}

	p.forwardToVAU(w, r, rm.Provider, rm.InsurantID, path, query, body)
}

// ProxyInfo is what GET /info tells about a proxy and its SMC-B.
type ProxyInfo struct {
	Name               string     `json:"name"`
	Env                Env        `json:"env"`
	Subject            string     `json:"subject"`
	AdmissionStatement *Admission `json:"admission_statement"`
}

// GetProxyInfo describes the proxy from its identity; an identity without admission
// statement is an error.
func (p *Proxy) GetProxyInfo() (*ProxyInfo, error) {
	identity := p.config.SecurityFunctions.Identity
	if identity == nil {
		return nil, errors.New("no SMC-B authn identity configured")
	}
	admission := identity.Admission()
	if admission == nil {
		return nil, errors.New("the SMC-B certificate has no admission statement")
	}
	return &ProxyInfo{
		Name:               p.config.Name,
		Env:                p.Env,
		Subject:            CommonName(identity.Subject()),
		AdmissionStatement: admission,
	}, nil
}

// HandleProxyInfo serves [Proxy.GetProxyInfo] as JSON.
func (p *Proxy) HandleProxyInfo(w http.ResponseWriter, _ *http.Request) {
	info, err := p.GetProxyInfo()
	if err != nil {
		slog.Error("Failed to get proxy info", "error", err)
		http.Error(w, fmt.Sprintf("failed to get proxy info: %v", err), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// GetProviders answers with the providers whose session can be opened.
func (p *Proxy) GetProviders(w http.ResponseWriter, _ *http.Request) {
	type Provider struct {
		Number          ProviderNumber `json:"number"`
		BaseURL         string         `json:"baseURL"`
		SessionOpenedAt string         `json:"sessionOpenedAt"`
	}
	providers := make([]Provider, 0, len(AllProviders))
	for _, providerNumber := range AllProviders {
		session, err := p.sessionManager.GetSession(providerNumber)
		if err != nil {
			slog.Error("Failed to get session", "provider", providerNumber, "error", err)
			continue
		}
		providers = append(providers, Provider{
			Number:          providerNumber,
			BaseURL:         session.BaseURL,
			SessionOpenedAt: session.OpenedAt.Format(time.RFC3339),
		})
	}
	writeJSON(w, http.StatusOK, providers)
}

// GetInsurants answers with the insurants the proxy has cached.
func (p *Proxy) GetInsurants(w http.ResponseWriter, _ *http.Request) {
	p.recordsLock.RLock()
	defer p.recordsLock.RUnlock()
	type InsurantModel struct {
		InsurantID     string `json:"insurantID"`
		ProviderNumber int    `json:"providerNumber"`
	}
	insurants := make([]InsurantModel, 0, len(p.records))
	for _, record := range p.records {
		insurants = append(insurants, InsurantModel{
			InsurantID:     record.InsurantID,
			ProviderNumber: int(record.Provider),
		})
	}
	writeJSON(w, http.StatusOK, insurants)
}

// copyAndPrepareHeaders copies headers from src to dst, while
// 1. removing or modifying headers that should not be forwarded to the provider.
// 2. adding necessary headers if they are not specified explicitly by the client
// hopByHopHeaderNames are the client connection's own (RFC 9110 Section 7.6.1) and its framing (RFC 9112
// Section 6): the inner request has its own connection and is framed anew from its body.
var hopByHopHeaderNames = []string{
	"connection",
	"content-length",
	"keep-alive",
	"proxy-authenticate",
	"proxy-authorization",
	"proxy-connection",
	"te",
	"trailer",
	"transfer-encoding",
	"upgrade",
}

func copyAndPrepareHeaders(src, dst http.Header) {
	// Connection names further headers that end with the client's connection (RFC 9110 Section 7.6.1).
	var connectionNamed []string
	for _, v := range src.Values("Connection") {
		for name := range strings.SplitSeq(v, ",") {
			connectionNamed = append(connectionNamed, strings.ToLower(strings.TrimSpace(name)))
		}
	}
	for n, v := range src {
		lowerN := strings.ToLower(n)
		if slices.Contains(proxyBlockedHeaderNames, lowerN) || slices.Contains(hopByHopHeaderNames, lowerN) || slices.Contains(connectionNamed, lowerN) {
			continue
		}
		dst[n] = v
	}

	if dst.Get("x-useragent") == "" {
		dst.Set("x-useragent", UserAgent)
	}

	if dst.Get("x-request-id") == "" {
		// set request id to uuid4
		dst.Set("x-request-id", uuid.NewV4().String())
	}
}
