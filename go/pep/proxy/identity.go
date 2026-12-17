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

import "strings"

// Kind is how a provider authenticates a user, and so what its claims may say. It comes from the configuration.
type Kind string

// The kinds of providers.
const (
	// KindIDPD is gematik's IDP-Dienst.
	KindIDPD Kind = "idpd"
	// KindOIDF is an IDP of the TI's OpenID Federation.
	KindOIDF Kind = "oidf"
	// KindOIDC is a plain OpenID Connect provider.
	KindOIDC Kind = "oidc"
)

// Identity is who is signed in, in the same terms for every kind of provider. What a provider does not state, or
// may not state, is empty.
type Identity struct {
	Kind    Kind
	Issuer  string
	Subject string
	// TIID is the identifier of the Telematikinfrastruktur: a Telematik-ID, or the KVNR of an insured person.
	TIID string
	// Profession is the OID of the role, 1.2.276.0.76.4.49 for an insured person.
	Profession string
	// Organization is the IK number of an insured person's insurer.
	Organization string
	// PreferredUsername, Email and Groups are a plain provider's. Email is empty unless the provider says that it
	// verified it.
	PreferredUsername string
	Email             string
	Groups            []string
}

// readIdentity reads claims, the claims of a verified ID token, as a provider of kind has them. A claim that this
// kind does not define is not read: a plain provider that sends professionOID gives nobody a profession.
func readIdentity(kind Kind, claims map[string]any) Identity {
	id := Identity{Kind: kind, Issuer: text(claims, "iss"), Subject: text(claims, "sub")}
	switch kind {
	case KindIDPD: // gemSpec_IDP_Dienst A_20524-07, A_22271-04
		id.TIID = text(claims, "idNummer")
		id.Profession = text(claims, "professionOID")
		id.Organization = text(claims, "organizationIK")
	case KindOIDF: // gemSpec_IDP_Sek A_22989-02
		id.TIID = text(claims, "urn:telematik:claims:id")
		id.Profession = text(claims, "urn:telematik:claims:profession")
		id.Organization = text(claims, "urn:telematik:claims:organization")
	case KindOIDC:
		id.PreferredUsername = text(claims, "preferred_username")
		if verified, _ := claims["email_verified"].(bool); verified {
			id.Email = text(claims, "email")
		}
		id.Groups = texts(claims, "groups")
	}
	return id
}

func text(claims map[string]any, name string) string {
	s, _ := claims[name].(string)
	return s
}

// texts reads a claim that is a list of strings, or one string for a list of one.
func texts(claims map[string]any, name string) []string {
	switch v := claims[name].(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// emailDomain returns the domain of address in lower case, or "" when address is not one local part, one @ and a
// domain. A quoted local part may hold a second @, after which readers disagree on the domain.
func emailDomain(address string) string {
	local, domain, ok := strings.Cut(address, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return ""
	}
	return lowerASCII(domain)
}

// lowerASCII folds A to Z alone: Unicode's folding maps letters of other scripts onto ASCII ones.
func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}
