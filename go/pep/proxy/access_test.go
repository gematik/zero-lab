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
	"encoding/base64"
	"encoding/json/v2"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const (
	doctor  = "1.2.276.0.76.4.30"
	insured = "1.2.276.0.76.4.49"
)

// What each kind of provider puts into an ID token: gemSpec_IDP_Dienst A_20524-07, gemSpec_IDP_Sek A_22989-02 and
// OpenID Connect Core 5.1.
var (
	idpdClaims = map[string]any{
		"iss": "https://idp.zentral.idp.splitdns.ti-dienste.de", "sub": "s-idpd", "idNummer": "1-HBA-Testkarte-1",
		"professionOID": doctor, "organizationName": "Praxis", "given_name": "Ada", "family_name": "Test",
	}
	oidfClaims = map[string]any{
		"iss": "https://idp.kasse.example", "sub": "s-oidf", "urn:telematik:claims:id": "X110411675",
		"urn:telematik:claims:profession": insured, "urn:telematik:claims:organization": "104212059",
	}
	oidcClaims = map[string]any{
		"iss": testIssuer, "sub": "s-oidc", "preferred_username": "ada", "email": "Ada@Example.org", "email_verified": true,
		"groups": []any{"staff", "ops"},
	}
)

func with(claims map[string]any, change map[string]any) map[string]any {
	out := maps.Clone(claims)
	maps.Copy(out, change)
	return out
}

func headersOf(t *testing.T, kind Kind, claims map[string]any, extra ...ExtraHeader) map[string]string {
	t.Helper()
	h := http.Header{}
	for _, name := range identityHeaders {
		h.Set(name, "forged")
	}
	if err := setIdentityHeaders(h, kind, claims, extra); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for name := range h {
		out[strings.TrimPrefix(http.CanonicalHeaderKey(name), "X-Auth-Request-")] = h.Get(name)
	}
	return out
}

func TestTheSameHeadersFromEachKindOfLogin(t *testing.T) {
	for _, c := range []struct {
		kind   Kind
		claims map[string]any
		want   map[string]string
	}{
		{KindIDPD, idpdClaims, map[string]string{"User": "s-idpd", "Profession": doctor}},
		{KindOIDF, oidfClaims, map[string]string{"User": "s-oidf", "Profession": insured, "Organization": "104212059"}},
		{KindOIDC, oidcClaims, map[string]string{"User": "s-oidc", "Preferred-Username": "ada", "Email": "Ada@Example.org", "Groups": "staff,ops"}},
		{"", oidcClaims, map[string]string{"User": "s-oidc"}},
	} {
		if got := headersOf(t, c.kind, c.claims); !maps.Equal(got, c.want) {
			t.Errorf("%q: %v, want %v", c.kind, got, c.want)
		}
	}
}

// Server rule 20: the KVNR leaves the proxy only where the deployment asks for it.
func TestServerRule20_TheTIIdentifierGoesOutOnlyWhereAskedFor(t *testing.T) {
	const kvnr = "X110411675"
	for name, value := range headersOf(t, KindOIDF, oidfClaims) {
		if decoded, _ := base64.RawURLEncoding.DecodeString(value); strings.Contains(value+string(decoded), kvnr) {
			t.Errorf("%s carries the KVNR", name)
		}
	}
	if got := headersOf(t, KindOIDF, oidfClaims, ExtraTIID)[http.CanonicalHeaderKey("TI-ID")]; got != kvnr {
		// The canonical form of X-Auth-Request-TI-ID is X-Auth-Request-Ti-Id.
		t.Errorf("TI-ID = %q", got)
	}
	raw, err := base64.RawURLEncoding.DecodeString(headersOf(t, KindOIDF, oidfClaims, ExtraIdentity)["Identity"])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil || claims["urn:telematik:claims:id"] != kvnr {
		t.Errorf("Identity = %s, %v", raw, err)
	}
}

// A plain provider says what it likes in its ID tokens; the claims of the Telematikinfrastruktur mean nothing in them.
func TestAPlainProviderGivesNobodyAProfession(t *testing.T) {
	forged := with(with(oidcClaims, idpdClaims), oidfClaims)
	forged["iss"] = testIssuer
	id := readIdentity(KindOIDC, forged)
	if id.Profession != "" || id.TIID != "" || id.Organization != "" {
		t.Errorf("identity = %+v", id)
	}
	if headers := headersOf(t, KindOIDC, forged, ExtraTIID); headers["Profession"] != "" || headers["Ti-Id"] != "" {
		t.Errorf("headers = %v", headers)
	}
}

func TestAnUnverifiedAddressIsNoAddress(t *testing.T) {
	for name, change := range map[string]map[string]any{
		"not verified":     {"email_verified": false},
		"a string":         {"email_verified": "true"},
		"nothing about it": {"email_verified": nil},
	} {
		if id := readIdentity(KindOIDC, with(oidcClaims, change)); id.Email != "" {
			t.Errorf("%s: %q", name, id.Email)
		}
	}
}

// A group is the provider's text. Sent as one member of a comma-separated list, "staff,admin" would be read as two.
func TestAGroupWithACommaIsNotTwoGroups(t *testing.T) {
	got := headersOf(t, KindOIDC, with(oidcClaims, map[string]any{"groups": []any{"staff,admin", "ops", 7, ""}}))
	if got["Groups"] != "ops" {
		t.Errorf("Groups = %q", got["Groups"])
	}
}

func TestRFC9110_5_5_AValueWithAControlCharacterIsNoHeader(t *testing.T) {
	got := headersOf(t, KindOIDC, with(oidcClaims, map[string]any{"preferred_username": "ada\r\nX-Admin: 1", "sub": "s\x00"}))
	if _, ok := got["Preferred-Username"]; ok || got["User"] != "" {
		t.Errorf("headers = %v", got)
	}
}

func TestAccessRules(t *testing.T) {
	access := Access{
		"practice": {{Kind: KindIDPD, Profession: []string{doctor, "1.2.276.0.76.4.50"}}},
		"patients": {{Kind: KindOIDF, Profession: []string{insured}, Organization: []string{"104212059"}}},
		"one":      {{Kind: KindIDPD, TIID: []string{"1-HBA-Testkarte-1"}}},
		"staff":    {{Kind: KindOIDC, Issuer: testIssuer, EmailDomain: []string{"example.org"}, Group: []string{"staff"}}},
		"ada":      {{Kind: KindOIDC, Issuer: testIssuer, Email: []string{"ada@example.org"}}, {Kind: KindOIDC, Issuer: testIssuer, Subject: []string{"other"}}},
		"partner":  {{Kind: KindOIDC, Issuer: "https://partner.example", Any: true}},
	}
	if err := access.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		kind   Kind
		claims map[string]any
		want   []string
	}{
		{"a doctor", KindIDPD, idpdClaims, []string{"one", "practice"}},
		{"another profession", KindIDPD, with(idpdClaims, map[string]any{"professionOID": insured}), []string{"one"}},
		{"a profession that only begins alike", KindIDPD, with(idpdClaims, map[string]any{"professionOID": doctor + "1", "idNummer": "x"}), nil},
		{"no profession", KindIDPD, with(idpdClaims, map[string]any{"professionOID": "", "idNummer": ""}), nil},
		{"an insured person", KindOIDF, oidfClaims, []string{"patients"}},
		{"of another insurer", KindOIDF, with(oidfClaims, map[string]any{"urn:telematik:claims:organization": "1"}), nil},
		{"the staff", KindOIDC, oidcClaims, []string{"ada", "staff"}},
		{"not in the group", KindOIDC, with(oidcClaims, map[string]any{"groups": []any{"ops"}}), []string{"ada"}},
		{"an unverified address", KindOIDC, with(oidcClaims, map[string]any{"email_verified": false}), nil},
		{"a subdomain", KindOIDC, with(oidcClaims, map[string]any{"email": "ada@sub.example.org"}), nil},
		{"a domain that ends alike", KindOIDC, with(oidcClaims, map[string]any{"email": "ada@evil-example.org"}), nil},
		{"a second @", KindOIDC, with(oidcClaims, map[string]any{"email": `"ada@evil.example"@example.org`}), nil},
		{"a letter that folds to ASCII", KindOIDC, with(oidcClaims, map[string]any{"email": "ada@example.orɡ"}), nil},
		{"the same claims under another issuer", KindOIDC, with(oidcClaims, map[string]any{"iss": "https://other.example"}), nil},
		{"the partner", KindOIDC, with(oidcClaims, map[string]any{"iss": "https://partner.example"}), []string{"partner"}},
		{"a provider that is not configured", "", with(idpdClaims, oidcClaims), nil},
	} {
		id := readIdentity(c.kind, c.claims)
		var got []string
		for name := range access {
			if access.admits(id, []string{name}) {
				got = append(got, name)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: admitted by %v, want %v", c.name, got, c.want)
		}
		if access.admits(id, nil) != (len(c.want) > 0) {
			t.Errorf("%s: all rules together differ from each", c.name)
		}
		if access.admits(id, []string{"nothing"}) {
			t.Errorf("%s: admitted by rules that do not exist", c.name)
		}
	}
	if (Access{"a": {{Kind: KindOIDC, Issuer: testIssuer}}}).admits(readIdentity(KindOIDC, oidcClaims), nil) {
		t.Error("a rule without a condition admits everybody without saying so")
	}
}

// Server rule 17: rules that admit nobody, everybody by accident, or by what a login cannot have stop the start.
func TestServerRule17_AccessRulesThatDoNotSayWhatTheySeemToAreRefused(t *testing.T) {
	oidc := func(change func(*AccessRule)) Access {
		rule := AccessRule{Kind: KindOIDC, Issuer: testIssuer}
		change(&rule)
		return Access{"a": {rule}}
	}
	for name, access := range map[string]Access{
		"none":                             nil,
		"an empty list":                    {"a": nil},
		"a name with a comma":              {"a,b": anyone["anyone"]},
		"an empty name":                    {"": anyone["anyone"]},
		"no kind":                          {"a": {{Any: true}}},
		"an unknown kind":                  {"a": {{Kind: "saml", Any: true}}},
		"no condition":                     oidc(func(*AccessRule) {}),
		"any beside a condition":           oidc(func(r *AccessRule) { r.Any, r.Group = true, []string{"g"} }),
		"a plain provider without issuer":  {"a": {{Kind: KindOIDC, Any: true}}},
		"a subject without issuer":         {"a": {{Kind: KindIDPD, Subject: []string{"s"}}}},
		"a profession of a plain provider": oidc(func(r *AccessRule) { r.Profession = []string{doctor} }),
		"a group of the IDP-Dienst":        {"a": {{Kind: KindIDPD, Group: []string{"g"}}}},
		"a condition without a value":      oidc(func(r *AccessRule) { r.Group = []string{} }),
		"an empty value":                   oidc(func(r *AccessRule) { r.Group = []string{"g", ""} }),
		"a domain with a wildcard":         oidc(func(r *AccessRule) { r.EmailDomain = []string{"*.example.org"} }),
		"a domain with an @":               oidc(func(r *AccessRule) { r.EmailDomain = []string{"@example.org"} }),
		"an address that is none":          oidc(func(r *AccessRule) { r.Email = []string{"example.org"} }),
		"one bad rule among the good":      {"a": {anyone["anyone"][0], {Kind: KindIDPD}}},
	} {
		if access.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
		cfg := testConfig(&fakeBackend{})
		cfg.Access = access
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: the server starts", name)
		}
	}
}

func FuzzEmailDomain(f *testing.F) {
	for _, seed := range []string{"a@example.org", "@example.org", "a@", "a@b@example.org", `"a@b"@example.org`, "a@EXAMPLE.org", "a@example.org\x00", "ａ＠example.org"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, address string) {
		domain := emailDomain(address)
		if domain == "" {
			return
		}
		// Whatever a reader takes for the separator, the first @ or the last, it reads the same domain.
		if i, j := strings.Index(address, "@"), strings.LastIndex(address, "@"); i != j || lowerASCII(address[i+1:]) != domain || i == 0 {
			t.Errorf("emailDomain(%q) = %q", address, domain)
		}
	})
}
