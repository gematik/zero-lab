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

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/gematik/zero-lab/go/kv"
	"github.com/gematik/zero-lab/go/oidftest"
	"github.com/gematik/zero-lab/go/openid"
	"github.com/gematik/zero-lab/go/openid/providers"
	"github.com/gematik/zero-lab/go/pep/proxy"
)

// These tests run a login from the browser's first request to the application's answer, by each kind of provider and
// in both deployments: zero-pep-proxy alone in front of the application, and behind an edge that asks /oauth2/auth.
// The plain provider and the federation are servers with their protocols. The IDP-Dienst is not: what it signs
// needs its Brainpool keys and gematik's trust list, which go/idpd tests; here stands its client's interface.

const publicHost = "rp.example"

// openidProvider is a plain OpenID provider where the user is signed in already: its authorization endpoint
// redirects with a code at once.
type openidProvider struct {
	*httptest.Server
	key    *ecdsa.PrivateKey
	claims map[string]any

	mu     sync.Mutex
	logins map[string]url.Values
}

func newOpenidProvider(t *testing.T, claims map[string]any) *openidProvider {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &openidProvider{key: key, claims: claims, logins: map[string]url.Values{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]any{
			"issuer": p.URL, "authorization_endpoint": p.URL + "/auth", "token_endpoint": p.URL + "/token",
			"jwks_uri": p.URL + "/jwks", "end_session_endpoint": p.URL + "/logout",
			"response_types_supported": []string{"code"}, "id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k", Algorithm: "ES256", Use: "sig"}}})
	})
	mux.HandleFunc("GET /auth", func(w http.ResponseWriter, r *http.Request) {
		q, code := r.URL.Query(), rand.Text()
		p.mu.Lock()
		p.logins[code] = q
		p.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound) //nolint:gosec // the test's own provider redirects to its one client
	})
	mux.HandleFunc("POST /token", p.token)
	p.Server = httptest.NewTLSServer(mux)
	t.Cleanup(p.Close)
	return p
}

func (p *openidProvider) token(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	login, ok := p.logins[r.FormValue("code")]
	delete(p.logins, r.FormValue("code"))
	p.mu.Unlock()
	if !ok || r.FormValue("client_secret") != "secret" || openid.S256Challenge(r.FormValue("code_verifier")) != login.Get("code_challenge") {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	claims := map[string]any{
		"iss": p.URL, "aud": login.Get("client_id"), "nonce": login.Get("nonce"),
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
	}
	maps.Copy(claims, p.claims)
	payload, err := json.Marshal(claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: p.key, KeyID: "k"}}, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	compact, err := signed.CompactSerialize()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	answer(w, map[string]any{"access_token": "access-token-of-the-provider", "token_type": "Bearer", "expires_in": 300, "id_token": compact})
}

func answer(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.MarshalWrite(w, v)
}

// idpDienst stands for go/idpd's client in the Authenticator flow: the login opens the app by its deep link, and the
// app's browser comes back with the code.
type idpDienst struct{ claims map[string]any }

func (idpDienst) Issuer() string { return "https://idp-dienst.example" }

func (idpDienst) AuthenticationURL(_ context.Context, login openid.Login) (string, error) {
	return "authenticator://?state=" + url.QueryEscape(login.State), nil
}

func (d idpDienst) Exchange(context.Context, openid.Login, string) (*openid.TokenResponse, error) {
	payload, err := json.Marshal(d.claims)
	if err != nil {
		return nil, err
	}
	return &openid.TokenResponse{IDTokenRaw: "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"}, nil
}

// deployment is zero-pep-proxy with its providers, in front of an application that answers with the headers it got.
type deployment struct {
	provider   *openidProvider
	federation *oidftest.Federation
	// outside reaches the deployment under its public name, and the providers.
	transport http.RoundTripper
	store     kv.Store
}

const accessFile = `access:
  staff:
    - kind: oidc
      issuer: %s
      email_domain: [example.org]
  patients:
    - kind: oidf
      profession: ["1.2.276.0.76.4.49"]
  practice:
    - kind: idpd
      profession: ["1.2.276.0.76.4.50"]
`

func deploy(t *testing.T, mode string) *deployment {
	t.Helper()
	provider := newOpenidProvider(t, map[string]any{"sub": "ada", "email": "ada@example.org", "email_verified": true, "groups": []string{"ops"}})
	federation := oidftest.New(t)

	// One transport for everything: each server of the test by its own certificate, the public name at the front.
	pool := x509.NewCertPool()
	pool.AddCert(provider.Certificate())
	base := federation.Client().Transport.(*http.Transport)
	var frontAddress string
	transport := base.Clone()
	transport.TLSClientConfig.RootCAs = pool
	federationHost := strings.TrimPrefix(federation.MasterURL(), "https://")
	federationHost, _, _ = strings.Cut(federationHost, "/")
	conn, err := tls.Dial("tcp", federationHost, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // reads the certificate of the test's own server
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(conn.ConnectionState().PeerCertificates[0])
	_ = conn.Close()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	dir := t.TempDir()
	_, _, entry := relyingPartyEntry(t, federation, dir, "  ")
	path := filepath.Join(dir, "openid-providers.yaml")
	if err := os.WriteFile(path, []byte(fmt.Sprintf("oidc:\n  - issuer: %s\n    client_id: rp\n    client_secret: secret\n    scopes: [openid]\n    name: Plain\noidf:\n%s", provider.URL, entry)), 0o600); err != nil {
		t.Fatal(err)
	}
	store := kv.NewMemory()
	set, err := loadProviders(path, "https://"+publicHost, client, newKVDocuments(store))
	if err != nil {
		t.Fatal(err)
	}
	set.Add(providers.Provider{Issuer: idpDienst{}.Issuer(), Name: "IDP-Dienst", Type: "idpd", Client: idpDienst{claims: map[string]any{
		"iss": idpDienst{}.Issuer(), "sub": "smcb", "professionOID": "1.2.276.0.76.4.50", "idNummer": "1-2-ARZT-1",
	}}})
	rp := set.Federation().(interface {
		ClientID() string
		SignEntityStatement() ([]byte, error)
	})
	federation.RegisterRelyingParty(rp.ClientID(), rp.SignEntityStatement)

	accessPath := filepath.Join(dir, "access.yaml")
	if err := os.WriteFile(accessPath, []byte(fmt.Sprintf(accessFile, provider.URL)), 0o600); err != nil {
		t.Fatal(err)
	}
	access, err := loadAccess(accessPath)
	if err != nil {
		t.Fatal(err)
	}

	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen := map[string]string{"path": r.URL.Path, "cookie": r.Header.Get("Cookie"), "authorization": r.Header.Get("Authorization")}
		for name := range r.Header {
			if rest, ok := strings.CutPrefix(name, "X-Auth-Request-"); ok {
				seen[rest] = r.Header.Get(name)
			}
		}
		answer(w, seen)
	}))
	t.Cleanup(app.Close)

	keyPath := filepath.Join(dir, "session.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := proxy.Config{
		Backend: proxy.NewProviderBackend(set), Sessions: newKVSessions(store), Revocations: proxy.NewMemoryRevocations(nil),
		Access: access, SnapshotKeyPath: keyPath, Hosts: []string{publicHost}, Logger: slog.New(slog.DiscardHandler),
	}
	if mode == "gateway" {
		cfg.Routes = []proxy.Route{
			{PathPrefix: "/", Upstream: app.URL, Inject: proxy.InjectIdentity},
			{PathPrefix: "/practice", Upstream: app.URL, Inject: proxy.InjectIdentity, Access: []string{"practice"}},
		}
	}
	server, err := proxy.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	front := server.Handler()
	if mode == "edge" {
		front = edge(t, server.Handler(), app.URL)
	}
	frontServer := httptest.NewTLSServer(front)
	t.Cleanup(frontServer.Close)
	frontAddress = frontServer.Listener.Addr().String()
	pool.AddCert(frontServer.Certificate())

	outside := transport.Clone()
	outside.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == publicHost+":443" {
			address = frontAddress
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	// httptest's certificate is for example.com and the loopback addresses.
	outside.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		name, _, _ := net.SplitHostPort(address)
		if name == publicHost {
			name = "example.com"
		}
		raw, err := outside.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12})
		return conn, conn.HandshakeContext(ctx)
	}
	return &deployment{provider: provider, federation: federation, transport: outside, store: store}
}

// edge is a reverse proxy with the contract of Caddy's forward_auth and nginx's auth_request: /oauth2/* and the
// entity statement go to pep; for everything else it asks /oauth2/auth, sends a browser without a session to the
// login, hands a refusal on, and copies the identity headers onto the request for the application.
func edge(t *testing.T, pep http.Handler, app string) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/oauth2/") || r.URL.Path == "/.well-known/openid-federation" {
			pep.ServeHTTP(w, r)
			return
		}
		target := "/oauth2/auth"
		if strings.HasPrefix(r.URL.Path, "/practice") {
			target += "?access=practice"
		}
		ask := httptest.NewRequest(http.MethodGet, target, nil)
		ask.Host, ask.Header = r.Host, r.Header.Clone()
		verdict := httptest.NewRecorder()
		pep.ServeHTTP(verdict, ask)
		switch verdict.Code {
		case http.StatusAccepted:
		case http.StatusUnauthorized:
			http.Redirect(w, r, "/oauth2/start?rd="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
			return
		default:
			w.WriteHeader(verdict.Code)
			_, _ = w.Write(verdict.Body.Bytes())
			return
		}
		out, err := http.NewRequestWithContext(r.Context(), r.Method, app+r.URL.RequestURI(), nil) //nolint:gosec // the test's edge forwards to the test's application
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		for name, values := range verdict.Header() {
			if strings.HasPrefix(name, "X-Auth-Request-") {
				out.Header[name] = values
			}
		}
		response, err := http.DefaultClient.Do(out) //nolint:gosec // as above
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
	})
}

func (d *deployment) browser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: d.transport, Jar: jar, Timeout: 10 * time.Second}
}

func open(t *testing.T, browser *http.Client, target string) (int, string, *url.URL) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "text/html")
	// What a client may not decide itself.
	request.Header.Set("X-Auth-Request-User", "root")
	request.Header.Set("X-Auth-Request-Profession", "forged")
	response, err := browser.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(body), response.Request.URL
}

// authURLOf reads the URL of the second device out of a waiting page.
var authURLOf = regexp.MustCompile(`(?:AUTH_URL = |window\.open\()"([^"]+)"`)

func waitingURL(t *testing.T, page string) string {
	t.Helper()
	m := authURLOf.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no authentication URL in:\n%s", page)
	}
	var out string
	if err := json.Unmarshal([]byte(`"`+m[1]+`"`), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (d *deployment) login(t *testing.T, kind string) (int, map[string]string, *http.Client) {
	t.Helper()
	const origin = "https://" + publicHost
	browser := d.browser(t)

	// The first request leads to the chooser, whatever the deployment.
	status, page, at := open(t, browser, origin+"/app?x=1")
	if status != http.StatusOK || at.Path != "/oauth2/sign_in" || at.Query().Get("rd") != "/app?x=1" || !strings.Contains(page, "IDP-Dienst") {
		t.Fatalf("first request: %d at %s", status, at)
	}
	issuer := map[string]string{"oidc": d.provider.URL, "oidf": d.federation.IDP().Issuer(), "idpd": idpDienst{}.Issuer()}[kind]
	status, page, at = open(t, browser, origin+"/oauth2/start?"+url.Values{"idp_iss": {issuer}, "rd": {"/app?x=1"}}.Encode())
	if kind != "oidc" {
		if status != http.StatusOK {
			t.Fatalf("waiting page: %d %s", status, page)
		}
		second := waitingURL(t, page)
		var callback string
		if kind == "oidf" {
			redirect, err := d.federation.Authorize(t.Context(), second)
			if err != nil {
				t.Fatal(err)
			}
			callback = redirect.String()
		} else {
			deepLink, err := url.Parse(second)
			if err != nil {
				t.Fatal(err)
			}
			callback = origin + "/oauth2/callback?" + url.Values{"code": {"c"}, "state": {deepLink.Query().Get("state")}}.Encode()
		}
		if status, page, _ = open(t, d.browser(t), callback); status != http.StatusOK {
			t.Fatalf("callback on the second device: %d %s", status, page)
		}
		if status, page, _ = open(t, browser, origin+"/oauth2/poll"); status != http.StatusOK || !strings.Contains(page, `"return_to":"/app?x=1"`) {
			t.Fatalf("poll: %d %s", status, page)
		}
		status, page, at = open(t, browser, origin+"/app?x=1")
	}
	if at.Path != "/app" {
		t.Fatalf("after the login at %s: %d %s", at, status, page)
	}
	var seen map[string]string
	if err := json.Unmarshal([]byte(page), &seen); err != nil {
		t.Fatalf("the application answered %d %s", status, page)
	}
	return status, seen, browser
}

func TestEndToEnd_EachLoginReachesTheApplicationInBothDeployments(t *testing.T) {
	for _, mode := range []string{"gateway", "edge"} {
		t.Run(mode, func(t *testing.T) {
			d := deploy(t, mode)
			for kind, want := range map[string]struct {
				headers  map[string]string
				practice int
			}{
				"oidc": {map[string]string{"User": "ada", "Email": "ada@example.org", "Groups": "ops"}, http.StatusForbidden},
				"oidf": {map[string]string{"Profession": oidftest.DefaultUser.Profession, "Organization": oidftest.DefaultUser.Organization}, http.StatusForbidden},
				"idpd": {map[string]string{"User": "smcb", "Profession": "1.2.276.0.76.4.50"}, http.StatusOK},
			} {
				t.Run(kind, func(t *testing.T) {
					status, seen, browser := d.login(t, kind)
					if status != http.StatusOK || seen["User"] == "" || seen["User"] == "root" {
						t.Fatalf("the application saw %v", seen)
					}
					for _, name := range []string{"User", "Email", "Groups", "Profession", "Organization"} {
						if expected, stated := want.headers[name]; (stated || name != "User") && seen[name] != expected {
							t.Errorf("%s = %q, want %q", name, seen[name], expected)
						}
					}
					if seen["Ti-Id"] != "" || seen["Identity"] != "" || seen["authorization"] != "" || strings.Contains(seen["cookie"], "PEP") {
						t.Errorf("the application got more than it needs: %v", seen)
					}
					if status, _, _ := open(t, browser, "https://"+publicHost+"/practice"); status != want.practice {
						t.Errorf("/practice = %d, want %d", status, want.practice)
					}
					d.storesNoToken(t)

					_, page, _ := open(t, browser, "https://"+publicHost+"/oauth2/sign_out")
					if !strings.Contains(page, "form") {
						t.Fatalf("sign-out page: %s", page)
					}
					response, err := browser.Do(signOutForm(t))
					if err != nil {
						t.Fatal(err)
					}
					body, _ := io.ReadAll(response.Body)
					_ = response.Body.Close()
					if response.StatusCode != http.StatusOK || strings.Contains(string(body), d.provider.URL+"/logout?client_id=rp") != (kind == "oidc") {
						t.Errorf("signed out: %d %s", response.StatusCode, body)
					}
					if _, _, at := open(t, browser, "https://"+publicHost+"/app"); at.Path != "/oauth2/sign_in" {
						t.Errorf("after the sign-out at %s", at)
					}
				})
			}
		})
	}
}

func signOutForm(t *testing.T) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+publicHost+"/oauth2/sign_out", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	return request
}

func (d *deployment) storesNoToken(t *testing.T) {
	t.Helper()
	keys, err := d.store.(interface {
		Keys(context.Context, string) ([]string, error)
	}).Keys(t.Context(), "pep:session:")
	if err != nil || len(keys) == 0 {
		t.Fatalf("sessions: %v, %v", keys, err)
	}
	for _, key := range keys {
		if record, _, _ := d.store.Get(t.Context(), key); bytes.Contains(record, []byte("token")) {
			t.Errorf("a session holds a token: %s", record)
		}
	}
}

// A person whom no rule admits sees the refusal in either deployment, and the application never sees the person.
func TestEndToEnd_ALoginNoRuleAdmitsEndsAtTheRefusal(t *testing.T) {
	for _, mode := range []string{"gateway", "edge"} {
		t.Run(mode, func(t *testing.T) {
			d := deploy(t, mode)
			d.provider.claims["email"] = "mallory@elsewhere.example"
			browser := d.browser(t)
			status, page, at := open(t, browser, "https://"+publicHost+"/oauth2/start?"+url.Values{"idp_iss": {d.provider.URL}, "rd": {"/app"}}.Encode())
			if status != http.StatusForbidden || at.Path != "/oauth2/callback" || !strings.Contains(page, "No access") {
				t.Errorf("%d at %s: %s", status, at, page)
			}
			if _, _, at := open(t, browser, "https://"+publicHost+"/app"); at.Path != "/oauth2/sign_in" {
				t.Errorf("then at %s", at)
			}
		})
	}
}
