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

package proxy

import (
	"context"
	"net/http"
	"net/url"
	"slices"
)

// Provider is a selectable identity provider for the sign-in chooser.
type Provider struct {
	Issuer  string `json:"iss"`
	Name    string `json:"name"`
	LogoURI string `json:"logo_uri,omitempty"`
	Type    Kind   `json:"type"`
}

// LoginStart is the result of beginning a login. Mode "redirect" means the browser navigates to AuthURL;
// "decoupled" means AuthURL is rendered as a QR for a second device (with an on-device redirect offered too).
type LoginStart struct {
	AuthURL  string
	Mode     string // "redirect" | "decoupled" (OIDF QR) | "authenticator" (idpd deep link)
	Provider *Provider
}

// Backend is what the /oauth2/* handlers log users in with.
type Backend interface {
	// Providers lists the IdPs for the chooser.
	Providers(ctx context.Context) ([]Provider, error)

	// DefaultIssuer returns the issuer to auto-start with when no idp_iss is given (a single configured
	// provider), or "" to show the chooser.
	DefaultIssuer() string

	// Kind returns the kind of the provider that issuer names in the configuration, or "" when no configured
	// provider can have that issuer. It is asked on every request and calls nobody.
	Kind(issuer string) Kind

	// StartLogin builds the authorization request for idpIss ("" = the default/single provider), mutating
	// sess (IDPIss, State, Nonce, CodeVerifier, CodeChallengeMethod) before it is persisted.
	StartLogin(ctx context.Context, sess *Session, idpIss string) (LoginStart, error)

	// Complete handles the redirect_uri callback: it exchanges code (using sess.State/CodeVerifier/IDPIss) and
	// fills sess.Identity with the claims of the verified ID token. It keeps no token.
	Complete(ctx context.Context, sess *Session, code string) error
}

// proxyRoute is an extra HTTP route a backend asks the server to mount outside /oauth2/* (e.g. the OIDF
// relying-party entity statement at /.well-known/openid-federation).
type proxyRoute struct {
	Pattern string
	Handler http.Handler
}

// routeProvider is optionally implemented by a Backend that needs extra top-level routes mounted.
type routeProvider interface {
	proxyRoutes() []proxyRoute
}

// providerSignOut is optionally implemented by a Backend whose providers may end their own session: it returns the
// URL the browser visits for that at the provider issuer names, or "" when that provider announces none.
type providerSignOut interface {
	signOutURL(issuer string) string
}

// registeredOAuthErrors are the error codes of an authorization response (RFC 6749 Section 4.1.2.1, OpenID
// Connect Core 3.1.2.6).
var registeredOAuthErrors = []string{
	"invalid_request", "unauthorized_client", "access_denied", "unsupported_response_type", "invalid_scope",
	"server_error", "temporarily_unavailable",
	"interaction_required", "login_required", "account_selection_required", "consent_required",
	"invalid_request_uri", "invalid_request_object", "request_not_supported", "request_uri_not_supported",
	"registration_not_supported",
}

// oauthErrorCode returns code when it is a registered one, and says that it is not otherwise: the value is the
// peer's and stays out of logs (servers.md rule 14).
func oauthErrorCode(code string) string {
	if slices.Contains(registeredOAuthErrors, code) {
		return code
	}
	return "an unregistered error code"
}

// IsLocalHTTP reports whether rawURL is plain http on this machine by name or loopback address, the one place where
// requiring TLS would only stop development. It takes no other form of those names.
func IsLocalHTTP(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "http" || parsed.User != nil {
		return false
	}
	host := parsed.Hostname()
	return host == "localhost" || host == "127.0.0.1"
}
