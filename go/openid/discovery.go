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

package openid

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// DiscoveryDocument is the part of the provider metadata (OpenID Connect Discovery 1.0 §3) this package reads.
type DiscoveryDocument struct {
	Issuer                           string   `json:"issuer"`
	AuthorizationEndpoint            string   `json:"authorization_endpoint"`
	TokenEndpoint                    string   `json:"token_endpoint"`
	JwksURI                          string   `json:"jwks_uri"`
	UserinfoEndpoint                 string   `json:"userinfo_endpoint"`
	RevocationEndpoint               string   `json:"revocation_endpoint"`
	EndSessionEndpoint               string   `json:"end_session_endpoint"` // OpenID Connect RP-Initiated Logout 1.0 §2.1
	ResponseTypesSupported           []string `json:"response_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
}

// FetchDiscoveryDocument fetches the metadata of the provider issuer (OpenID Connect Discovery 1.0 section 4). The
// document has to answer with 200 and name exactly issuer (section 4.3).
//
// The comparison knows no exception. Entra ID's multi-tenant documents (/common, /organizations) name the issuer
// https://login.microsoftonline.com/{tenantid}/v2.0, which no ID token carries, so verifying an ID token against it
// could never succeed either; a single tenant's document names itself, with the tenant as its GUID, and that GUID is
// what the configuration has to hold.
func FetchDiscoveryDocument(ctx context.Context, issuer string, httpClient *http.Client) (*DiscoveryDocument, error) {
	if err := requireHTTPS("issuer", issuer); err != nil {
		return nil, err
	}
	// Section 4.1: a terminating / is removed before the path is appended, and stays part of the issuer.
	location := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return nil, errors.New("discovery document: no request can be built for the issuer")
	}
	resp, err := httpClient.Do(request)
	if err != nil {
		return nil, fmt.Errorf("unable to get discovery document: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery document status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, errors.New("discovery document: unable to read the body")
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("discovery document larger than %d bytes", maxResponseBytes)
	}

	var doc DiscoveryDocument
	if err := UnmarshalObject(body, PayloadDepth, PayloadMembers, &doc); err != nil {
		return nil, fmt.Errorf("discovery document: %w", err)
	}
	if doc.Issuer != issuer {
		return nil, errors.New("discovery document names another issuer than the configured one")
	}
	for name, endpoint := range map[string]string{
		"authorization_endpoint": doc.AuthorizationEndpoint,
		"token_endpoint":         doc.TokenEndpoint,
		"jwks_uri":               doc.JwksURI,
		"userinfo_endpoint":      doc.UserinfoEndpoint,
		"revocation_endpoint":    doc.RevocationEndpoint,
		"end_session_endpoint":   doc.EndSessionEndpoint,
	} {
		if endpoint == "" {
			continue
		}
		if err := requireHTTPS(name, endpoint); err != nil {
			return nil, fmt.Errorf("discovery document: %w", err)
		}
	}

	return &doc, nil
}

// requireHTTPS refuses anything but an https URL (OpenID Connect Discovery 1.0 section 3): a code, a token or
// the keys that verify an ID token must not travel without TLS.
func requireHTTPS(name, raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return fmt.Errorf("%s must be an https URL", name)
	}
	return nil
}
