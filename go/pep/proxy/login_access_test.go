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
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gematik/zero-lab/go/openid/providers"
)

// staffAndOps has two lists of rules, of which the fake backend's user matches the first.
func staffAndOps(t *testing.T, change func(*Config)) *Server {
	t.Helper()
	cfg := testConfig(&fakeBackend{identity: map[string]any{"sub": "u1", "groups": []any{"staff"}}})
	cfg.Access = Access{
		"staff": {{Kind: KindOIDC, Issuer: testIssuer, Group: []string{"staff"}}},
		"ops":   {{Kind: KindOIDC, Issuer: testIssuer, Group: []string{"ops"}}},
	}
	if change != nil {
		change(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sessionWith(t *testing.T, s *Server, groups ...any) *http.Cookie {
	t.Helper()
	sess := s.sessions.create()
	sess.Identity = map[string]any{"iss": testIssuer, "sub": "u1", "groups": groups}
	if err := s.sessions.save(t.Context(), sess); err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: s.cookie.Name, Value: sess.token} //nolint:gosec // request cookie in a test: only name and value go on the wire
}

func TestForwardAuthAsksTheNamedRules(t *testing.T) {
	s := staffAndOps(t, nil)
	staff, nobody := sessionWith(t, s, "staff"), sessionWith(t, s, "guests")
	for _, c := range []struct {
		target string
		cookie *http.Cookie
		want   int
	}{
		{"/oauth2/auth", staff, http.StatusAccepted},
		{"/oauth2/auth?access=staff", staff, http.StatusAccepted},
		{"/oauth2/auth?access=ops,staff", staff, http.StatusAccepted},
		{"/oauth2/auth?access=ops", staff, http.StatusForbidden},
		{"/oauth2/auth", nobody, http.StatusForbidden},
		{"/oauth2/auth?access=staff", nobody, http.StatusForbidden},
		// What the edge asks for and this server does not know may not widen who enters.
		{"/oauth2/auth?access=nothing", staff, http.StatusForbidden},
		{"/oauth2/auth?access=staff,nothing", staff, http.StatusForbidden},
		{"/oauth2/auth?access=", staff, http.StatusForbidden},
		{"/oauth2/auth?access=ops&access=staff", staff, http.StatusForbidden},
		{"/oauth2/auth?allowed_groups=ops", staff, http.StatusForbidden},
	} {
		rec := send(s, http.MethodGet, c.target, c.cookie, nil)
		if rec.Code != c.want {
			t.Errorf("%s: %d, want %d", c.target, rec.Code, c.want)
		}
		if user := rec.Header().Get(headerUser); (user == "u1") != (c.want == http.StatusAccepted) {
			t.Errorf("%s: %s = %q with status %d", c.target, headerUser, user, rec.Code)
		}
	}
	rec := send(s, http.MethodGet, "/oauth2/auth?access=ops", staff, map[string]string{"Accept": "text/html"})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "No access") {
		t.Errorf("a browser reads %d %s", rec.Code, rec.Body)
	}
}

// The snapshot admits without a look at the store, and so must still ask the rules.
func TestTheSnapshotIsJudgedByTheRulesToo(t *testing.T) {
	s := staffAndOps(t, func(cfg *Config) { cfg.SnapshotKeyPath = writeKeyFile(t, "key") })
	token, err := s.snap.mint("sid", map[string]any{"iss": testIssuer, "sub": "u1", "groups": []any{"staff"}})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: s.snapCookie.Name, Value: token} //nolint:gosec // request cookie in a test: only name and value go on the wire
	for target, want := range map[string]int{"/oauth2/auth": http.StatusAccepted, "/oauth2/auth?access=ops": http.StatusForbidden} {
		if rec := send(s, http.MethodGet, target, cookie, nil); rec.Code != want {
			t.Errorf("%s: %d, want %d", target, rec.Code, want)
		}
	}
}

func TestAGatewayRouteAsksItsRules(t *testing.T) {
	var reached []string
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { reached = append(reached, r.URL.Path) }))
	defer upstream.Close()
	s := staffAndOps(t, func(cfg *Config) {
		cfg.Routes = []Route{
			{PathPrefix: "/", Upstream: upstream.URL, Gate: GateSession, Inject: InjectIdentity},
			{PathPrefix: "/ops", Upstream: upstream.URL, Gate: GateSession, Access: []string{"ops"}},
		}
	})
	staff, nobody := sessionWith(t, s, "staff"), sessionWith(t, s, "guests")
	for _, c := range []struct {
		target string
		cookie *http.Cookie
		want   int
	}{{"/app", staff, http.StatusOK}, {"/ops/x", staff, http.StatusForbidden}, {"/app", nobody, http.StatusForbidden}} {
		reached = nil
		if rec := send(s, http.MethodGet, c.target, c.cookie, nil); rec.Code != c.want || (len(reached) > 0) != (c.want == http.StatusOK) {
			t.Errorf("%s: %d, upstream reached %v, want %d", c.target, rec.Code, reached, c.want)
		}
	}
	if rec := send(s, http.MethodGet, "/ops/x", staff, map[string]string{"Accept": "text/html"}); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "No access") {
		t.Errorf("a browser reads %d %s", rec.Code, rec.Body)
	}
}

func TestServerRule17_RoutesThatCannotHoldTheirRulesAreRefused(t *testing.T) {
	for name, route := range map[string]Route{
		"rules that do not exist":       {Gate: GateSession, Access: []string{"nothing"}},
		"rules on an open route":        {Gate: GateNone, Access: []string{"staff"}},
		"an identity on an open route":  {Gate: GateNone, Inject: InjectIdentity},
		"a token":                       {Gate: GateSession, Inject: "dpop"},
		"an unknown header":             {Gate: GateSession, Inject: InjectIdentity, Headers: []ExtraHeader{"kvnr"}},
		"headers without an identity":   {Gate: GateSession, Headers: []ExtraHeader{ExtraTIID}},
		"rules and the snapshot is off": {Access: []string{"staff"}},
	} {
		route.PathPrefix, route.Upstream = "/", "http://app"
		cfg := testConfig(&fakeBackend{})
		cfg.Access = Access{"staff": {{Kind: KindOIDC, Issuer: testIssuer, Group: []string{"staff"}}}}
		cfg.Routes = []Route{route}
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: the server starts", name)
		}
	}
}

// A login that succeeds and that no rule admits leaves no session, and the log names neither the person nor a claim.
func TestARefusedLoginLeavesNoSession(t *testing.T) {
	var logs bytes.Buffer
	s := staffAndOps(t, func(cfg *Config) {
		cfg.Backend = &fakeBackend{identity: map[string]any{"sub": "person-1", "groups": []any{"guests"}}}
		cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	cookie := startLogin(t, s)
	rec := callback(s, "state=test-state&code=c", cookie)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "No access") {
		t.Fatalf("callback = %d %s", rec.Code, rec.Body)
	}
	if rec := send(s, http.MethodGet, "/oauth2/userinfo", cookie, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("userinfo = %d", rec.Code)
	}
	if !strings.Contains(logs.String(), "no access rule admits") || strings.Contains(logs.String(), "person-1") || strings.Contains(logs.String(), "guests") {
		t.Errorf("log:\n%s", logs.String())
	}
}

// On another device the refusal is shown there, and the browser that waits for the login learns of it once.
func TestAWaitingBrowserLearnsOfTheRefusal(t *testing.T) {
	s := staffAndOps(t, func(cfg *Config) {
		cfg.Backend = &modeBackend{identity: map[string]any{"sub": "u1"}, mode: "decoupled"}
	})
	cookie := startLogin(t, s)
	if rec := callback(s, "state=test-state&code=c", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("callback on the other device = %d", rec.Code)
	}
	if rec := send(s, http.MethodGet, "/oauth2/auth", cookie, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("the waiting browser's session passes: %d", rec.Code)
	}
	if rec := send(s, http.MethodGet, "/oauth2/poll", cookie, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"denied":true`) {
		t.Errorf("poll = %d %s", rec.Code, rec.Body)
	}
	if rec := send(s, http.MethodGet, "/oauth2/poll", cookie, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("a second poll = %d", rec.Code)
	}
}

type signOutBackend struct{ fakeBackend }

func (*signOutBackend) signOutURL(issuer string) string { return issuer + "/logout?client_id=c" }

// The provider's session is the user's to end: the page offers it and sends nobody there.
func TestTheSignedOutPageOffersTheProvidersSignOut(t *testing.T) {
	s := staffAndOps(t, func(cfg *Config) { cfg.Backend = &signOutBackend{} })
	sess := s.sessions.create()
	sess.IDPIss, sess.Identity = testIssuer, map[string]any{"iss": testIssuer, "sub": "u1"}
	if err := s.sessions.save(t.Context(), sess); err != nil {
		t.Fatal(err)
	}
	rec := send(s, http.MethodGet, "/oauth2/sign_out", &http.Cookie{Name: s.cookie.Name, Value: sess.token}, map[string]string{"Sec-Fetch-Site": "same-origin"}) //nolint:gosec // request cookie in a test: only name and value go on the wire
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `href="https://idp.example/logout?client_id=c"`) {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
	rec = send(s, http.MethodGet, "/oauth2/sign_out", &http.Cookie{Name: "other", Value: "x"}, map[string]string{"Sec-Fetch-Site": "same-origin"}) //nolint:gosec // as above
	if strings.Contains(rec.Body.String(), "/logout") {
		t.Error("a browser without a session is offered a provider's sign-out")
	}
}

func TestTheKindComesFromTheConfiguration(t *testing.T) {
	configured := []providers.Provider{
		{Issuer: "https://op", Type: "oidc"},
		{Issuer: "https://idp-dienst", Type: "idpd"},
	}
	alone, federated := NewProviderBackend(providers.New(nil, configured...)), NewProviderBackend(providers.New(noFederation{}, configured...))
	for issuer, want := range map[string][2]Kind{
		"https://op":         {KindOIDC, KindOIDC},
		"https://idp-dienst": {KindIDPD, KindIDPD},
		"https://kasse":      {"", KindOIDF},
		"":                   {"", ""},
	} {
		if got := [2]Kind{alone.Kind(issuer), federated.Kind(issuer)}; got != want {
			t.Errorf("%q: %q, want %q", issuer, got, want)
		}
	}
}

type noFederation struct{ providers.Federation }

// any: true is every login of its kind, and of no other.
func TestARuleForOneKindAdmitsNoOther(t *testing.T) {
	access := Access{"professionals": {{Kind: KindIDPD, Any: true}}}
	for kind, claims := range map[Kind]map[string]any{KindIDPD: idpdClaims, KindOIDF: oidfClaims, KindOIDC: oidcClaims, "": idpdClaims} {
		if got := access.admits(readIdentity(kind, claims), nil); got != (kind == KindIDPD) {
			t.Errorf("%q admitted: %v", kind, got)
		}
	}
}

// An application behind an open route trusts the header names as much as one behind a gate.
func TestNoRouteForwardsAForgedIdentity(t *testing.T) {
	var got http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header }))
	defer upstream.Close()
	s := staffAndOps(t, func(cfg *Config) {
		cfg.Routes = []Route{
			{PathPrefix: "/open", Upstream: upstream.URL, Gate: GateNone},
			{PathPrefix: "/gated", Upstream: upstream.URL, Gate: GateSession},
			{PathPrefix: "/identity", Upstream: upstream.URL, Gate: GateSession, Inject: InjectIdentity},
		}
	})
	forged := map[string]string{"Authorization": "Bearer forged"}
	for _, name := range identityHeaders {
		forged[name] = "forged"
	}
	for _, path := range []string{"/open", "/gated", "/identity"} {
		got = nil
		send(s, http.MethodGet, path, sessionWith(t, s, "staff"), forged)
		if got == nil {
			t.Fatalf("%s did not reach the application", path)
		}
		for name := range forged {
			if got.Get(name) == "forged" || got.Get(name) == "Bearer forged" {
				t.Errorf("%s: the application got the client's %s", path, name)
			}
		}
	}
}
