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
	"fmt"
	"net/http"
	"strings"
	"uuid"

	"github.com/gematik/zero-lab/go/openid"
	"github.com/gematik/zero-lab/go/openid/providers"
)

// providerBackend drives openid.Client providers (standard OIDC; OIDF and idpd also implement openid.Client) and
// issues a local session.
//
// Static providers (plain OIDC, idpd) are pre-constructed in byIssuer/order. An optional OIDF relying
// party resolves federation issuers dynamically (rp.NewClient(issuer)) and contributes its federation IdP
// list to the chooser; it also serves its entity statement at /.well-known/openid-federation.
type providerBackend struct {
	set *providers.Set
}

// NewProviderBackend returns the Backend that logs users in at the providers of set.
func NewProviderBackend(set *providers.Set) Backend {
	return &providerBackend{set: set}
}

// Kind implements [Backend]. An issuer that no static provider has can only be an IDP of the federation.
func (b *providerBackend) Kind(issuer string) Kind {
	if issuer == "" {
		return ""
	}
	for _, provider := range b.set.Configured() {
		if provider.Issuer == issuer {
			return Kind(provider.Type)
		}
	}
	if b.set.Federation() != nil {
		return KindOIDF
	}
	return ""
}

// signOutURL implements providerSignOut for the providers whose client knows of an end-session endpoint.
func (b *providerBackend) signOutURL(issuer string) string {
	for _, provider := range b.set.Configured() {
		if client, ok := provider.Client.(interface{ EndSessionURL() string }); ok && provider.Issuer == issuer {
			return client.EndSessionURL()
		}
	}
	return ""
}

func (b *providerBackend) get(ctx context.Context, issuer string) (providers.Provider, error) {
	if issuer == "" {
		return b.set.Default()
	}
	return b.set.Provider(ctx, issuer)
}

func providerOf(info providers.Info) Provider {
	return Provider{Issuer: info.Issuer, Name: info.Name, LogoURI: info.LogoURI, Type: Kind(info.Type)}
}

func (b *providerBackend) DefaultIssuer() string {
	// Only auto-start when there is exactly one static provider and no federation to choose from.
	if configured := b.set.Configured(); b.set.Federation() == nil && len(configured) == 1 {
		return configured[0].Issuer
	}
	return ""
}

func (b *providerBackend) Providers(ctx context.Context) ([]Provider, error) {
	infos, err := b.set.Providers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Provider, 0, len(infos))
	for _, info := range infos {
		out = append(out, providerOf(info))
	}
	return out, nil
}

func (b *providerBackend) StartLogin(ctx context.Context, sess *Session, idpIss string) (LoginStart, error) {
	provider, err := b.get(ctx, idpIss)
	if err != nil {
		return LoginStart{}, err
	}
	sess.IDPIss = provider.Issuer
	sess.State = uuid.NewV4().String()
	sess.Nonce = uuid.NewV4().String()
	sess.CodeVerifier = openid.GenerateVerifier()
	sess.CodeChallengeMethod = openid.CodeChallengeMethodS256

	authURL, err := provider.Client.AuthenticationURL(ctx, openid.Login{State: sess.State, Nonce: sess.Nonce, Verifier: sess.CodeVerifier})
	if err != nil {
		return LoginStart{}, err
	}
	// Pick the front-end flow: idpd's authenticator:// deep link → a wait page that opens the app and
	// polls; OIDF's PAR URL → the decoupled QR; everything else → a plain redirect.
	mode := "redirect"
	switch {
	case strings.HasPrefix(authURL, "authenticator://"):
		mode = "authenticator"
	case provider.Type == string(KindOIDF):
		mode = "decoupled"
	}
	p := providerOf(provider.Info)
	return LoginStart{AuthURL: authURL, Mode: mode, Provider: &p}, nil
}

func (b *providerBackend) Complete(ctx context.Context, sess *Session, code string) error {
	provider, err := b.get(ctx, sess.IDPIss)
	if err != nil {
		return err
	}
	tr, err := provider.Client.Exchange(ctx, openid.Login{Nonce: sess.Nonce, Verifier: sess.CodeVerifier}, code)
	if err != nil {
		return err
	}
	var claims map[string]any
	if err := tr.Claims(&claims); err != nil {
		return fmt.Errorf("decode id_token claims: %w", err)
	}
	sess.Identity = claims
	return nil
}

// entityStatementServer is a federation's relying party, which has an entity statement to serve.
type entityStatementServer interface {
	Serve(w http.ResponseWriter, r *http.Request)
}

// proxyRoutes serves the OIDF relying-party entity statement so the federation (and the OPs) can resolve
// this proxy as a relying party.
func (b *providerBackend) proxyRoutes() []proxyRoute {
	server, ok := b.set.Federation().(entityStatementServer)
	if !ok {
		return nil
	}
	return []proxyRoute{{
		Pattern: "GET /.well-known/openid-federation",
		Handler: http.HandlerFunc(server.Serve),
	}}
}
