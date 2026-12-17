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

package oidftest_test

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gematik/zero-lab/go/oidf"
	"github.com/gematik/zero-lab/go/oidftest"
	"github.com/gematik/zero-lab/go/openid"
)

// These tests run a relying party built by oidf.New against the test federation: the master's documents, the IdP
// list, the IDP's statement and signed JWKS, PAR and the token request over mutual TLS, and the encrypted ID token.

const rpEntity = "https://rp.example"

// clientCertificate is a self-signed certificate for self_signed_tls_client_auth.
func clientCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "rp.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func newKeys(t *testing.T) oidf.Keys {
	t.Helper()
	agreement, err := newKey(t).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	return oidf.Keys{
		Sign: newKey(t), SignKID: "sign",
		Decrypt: agreement, DecryptKID: "enc",
		Client: clientCertificate(t), ClientKID: "client",
	}
}

// relyingParty builds a relying party of the federation with keys, the config changed first, without registering it.
func relyingParty(t *testing.T, federation *oidftest.Federation, keys oidf.Keys, change func(*oidf.RelyingPartyConfig)) *oidf.RelyingParty {
	t.Helper()
	cfg := &oidf.RelyingPartyConfig{
		Subject:      rpEntity,
		FedMasterURL: federation.MasterURL(),
		FedMasterJWK: &oidf.Jwk{Key: &federation.TrustAnchor().Keys[0]},
		RelyingParty: oidf.RelyingPartyMetadata{
			ClientName:          "rp",
			OrganizationName:    "Example",
			RedirectURIs:        []string{rpEntity + "/cb"},
			Keywords:            []string{"product_type:zero-lab", "product_type_version:0.0.0"},
			Contacts:            []string{"support@example.invalid"},
			TIFeaturesSupported: &oidf.TIFeatures{IDTokenVersionSupported: []string{"1.0.0", "2.0.0"}},
		},
		FederationEntity: oidf.FederationEntity{Name: "rp", OrganizationName: "Example"},
		HTTPClient:       federation.Client(),
		Documents:        oidf.NewMemoryDocuments(16, nil),
	}
	if change != nil {
		change(cfg)
	}
	rp, err := oidf.New(t.Context(), cfg, keys)
	if err != nil {
		t.Fatal(err)
	}
	return rp
}

// registered is a relying party of a new federation, onboarded by the master, and a client of the federation's IDP.
func registered(t *testing.T) (*oidftest.Federation, *oidf.RelyingPartyClient) {
	t.Helper()
	federation := oidftest.New(t)
	rp := relyingParty(t, federation, newKeys(t), nil)
	federation.RegisterRelyingParty(rp.ClientID(), rp.SignEntityStatement)
	client, err := rp.Client(t.Context(), federation.IDP().Issuer())
	if err != nil {
		t.Fatal(err)
	}
	return federation, client
}

func newLogin() openid.Login {
	return openid.Login{State: rand.Text(), Nonce: rand.Text(), Verifier: openid.GenerateVerifier()}
}

// authorize pushes the login's request and follows the IDP's authorization endpoint to the code it redirects with.
func authorize(t *testing.T, federation *oidftest.Federation, client *oidf.RelyingPartyClient, login openid.Login) string {
	t.Helper()
	authenticationURL, err := client.AuthenticationURL(t.Context(), login)
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := federation.Authorize(t.Context(), authenticationURL)
	if err != nil {
		t.Fatal(err)
	}
	if got := redirect.Scheme + "://" + redirect.Host + redirect.Path; got != rpEntity+"/cb" {
		t.Fatalf("redirected to %s", got)
	}
	if redirect.Query().Get("state") != login.State {
		t.Fatal("the redirect carries another state")
	}
	return redirect.Query().Get("code")
}

// login logs in at the federation's IDP from the start to the identity.
func login(t *testing.T, federation *oidftest.Federation, client *oidf.RelyingPartyClient) (*oidf.Identity, *openid.TokenResponse, error) {
	t.Helper()
	login := newLogin()
	code := authorize(t, federation, client, login)
	return client.ExchangeIdentity(t.Context(), login, code)
}

// providerError is the IDP's refusal as the relying party returns it.
func providerError(t *testing.T, err error, code string) {
	t.Helper()
	var refusal *oidf.Error
	if !errors.As(err, &refusal) || refusal.ErrorCode != code {
		t.Fatalf("err = %v, want the IDP's %s", err, code)
	}
}

// gemSpec_IDP_FD A_23195: the ID token is decrypted with the relying party's own key before it is used, and verified
// with the IDP's signed JWKS (A_23049). The whole login runs: PAR, authorization, token request, identity.
func TestA_23195_TheNestedIDTokenIsDecryptedAndVerified(t *testing.T) {
	federation, client := registered(t)
	identity, response, err := login(t, federation, client)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(response.IDTokenRaw, ".") != 2 {
		t.Errorf("IDTokenRaw is not the inner JWS")
	}
	user := oidftest.DefaultUser
	if identity.Issuer != federation.IDP().Issuer() || identity.Personal.Subject == "" ||
		identity.Personal.DisplayName != user.DisplayName || identity.Personal.ID != user.ID ||
		identity.Profession != user.Profession || identity.Organization != user.Organization {
		t.Errorf("identity %s: sub %q display_name %q id %q", identity, identity.Personal.Subject, identity.Personal.DisplayName, identity.Personal.ID)
	}
	if identity.ACR != oidf.LoAHigh || !slices.Equal(identity.AMR, []string{oidftest.DefaultAMR}) || identity.IDTokenVersion != "1.0.0" {
		t.Errorf("acr %s amr %v version %s", identity.ACR, identity.AMR, identity.IDTokenVersion)
	}
	if !slices.Equal(identity.Scopes, []string{"openid", "urn:telematik:display_name", "urn:telematik:versicherter"}) {
		t.Errorf("scopes %v", identity.Scopes)
	}
	// Scope urn:telematik:geburtsdatum was not asked for (gemSpec_IDP_Sek Tabelle 6).
	if identity.Personal.Birthdate != "" {
		t.Error("birthdate without its scope")
	}
}

// gemSpec_IDP_FD A_23049, OIDC Core 3.1.3.7 step 11: a token issued for another login must not be accepted for this one.
func TestA_23049_AnIDTokenOfAnotherLoginIsRefused(t *testing.T) {
	federation, client := registered(t)
	first := newLogin()
	code := authorize(t, federation, client, first)
	another := first
	another.Nonce = rand.Text()
	if _, _, err := client.ExchangeIdentity(t.Context(), another, code); !errors.Is(err, openid.ErrNonceMismatch) {
		t.Fatalf("err = %v", err)
	}
}

// gemSpec_IDP_FD A_23049, OIDC Core 3.1.3.7 step 9: an ID token past its exp is refused.
func TestA_23049_AnExpiredIDTokenIsRefused(t *testing.T) {
	federation, client := registered(t)
	federation.IDP().ExpireIDToken()
	if _, _, err := login(t, federation, client); !errors.Is(err, openid.ErrTokenExpired) {
		t.Fatalf("err = %v", err)
	}
	if _, _, err := login(t, federation, client); err != nil {
		t.Fatalf("the next login: %v", err)
	}
}

// gemSpec_IDP_FD A_28484: an acr lower than the login asked for, high by default, is refused.
func TestA_28484_AnIDPIssuingALowerACRIsRefused(t *testing.T) {
	federation, client := registered(t)
	federation.IDP().IssueACR(oidf.LoASubstantial)
	if _, _, err := login(t, federation, client); !errors.Is(err, oidf.ErrACR) {
		t.Fatalf("err = %v", err)
	}
}

// gemSpec_IDP_FedMaster Tabelle 8, servers.md rule 2: an IDP off the master's IdP list is refused before anything is
// fetched at or about it.
func TestFedMaster_IdPList_AnUnlistedIDPIsRefusedBeforeAnyFetch(t *testing.T) {
	federation := oidftest.New(t)
	federation.IDP().Unlist()
	rp := relyingParty(t, federation, newKeys(t), nil)
	if _, err := rp.Client(t.Context(), federation.IDP().Issuer()); !errors.Is(err, oidf.ErrIDPNotAdmitted) {
		t.Fatalf("err = %v", err)
	}
	for _, path := range []string{"/fetch", "/idp/.well-known/openid-federation", "/idp/jwks"} {
		if n := federation.Requests(path); n != 0 {
			t.Errorf("%s fetched %d times", path, n)
		}
	}
}

// gemSpec_IDP_FD A_22861: an ID token signed with a key the kept JWKS does not name refetches the signed JWKS once,
// and the rotated key verifies.
func TestA_22861_ARotatedKeyIsFetchedOnce(t *testing.T) {
	federation, client := registered(t)
	if _, _, err := login(t, federation, client); err != nil {
		t.Fatal(err)
	}
	federation.IDP().RotateKey()
	if _, _, err := login(t, federation, client); err != nil {
		t.Fatal(err)
	}
	if n := federation.Requests("/idp/jwks"); n != 2 {
		t.Fatalf("the signed JWKS fetched %d times, want 2", n)
	}
	if _, _, err := login(t, federation, client); err != nil {
		t.Fatal(err)
	}
	if n := federation.Requests("/idp/jwks"); n != 2 {
		t.Fatalf("the signed JWKS fetched %d times after the refetch, want 2", n)
	}
}

// RFC 8705 section 2.2, gemSpec_IDP_FD A_23183: the IDP takes only the client certificate the relying party's statement
// publishes as x5c.
func TestRFC8705_2_2_AClientCertificateOtherThanTheStatementsIsRefusedAtPAR(t *testing.T) {
	federation := oidftest.New(t)
	rp := relyingParty(t, federation, newKeys(t), nil)
	// The statement the master onboards is one of the same entity with another client certificate.
	published := relyingParty(t, federation, newKeys(t), nil)
	federation.RegisterRelyingParty(published.ClientID(), published.SignEntityStatement)
	client, err := rp.Client(t.Context(), federation.IDP().Issuer())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.AuthenticationURL(t.Context(), newLogin())
	providerError(t, err, "invalid_client")
	if !strings.Contains(federation.IDP().LastError(), "x5c") {
		t.Errorf("refused for %q", federation.IDP().LastError())
	}
}

// RFC 6749 section 4.1.2: an authorization code is redeemed once.
func TestRFC6749_4_1_2_ACodeIsRedeemedOnce(t *testing.T) {
	federation, client := registered(t)
	login := newLogin()
	code := authorize(t, federation, client, login)
	if _, _, err := client.ExchangeIdentity(t.Context(), login, code); err != nil {
		t.Fatal(err)
	}
	_, _, err := client.ExchangeIdentity(t.Context(), login, code)
	providerError(t, err, "invalid_grant")
	if !strings.Contains(federation.IDP().LastError(), "code is unknown or used") {
		t.Errorf("refused for %q", federation.IDP().LastError())
	}
}

// RFC 7636 section 4.6: the token request has to carry the verifier of the challenge pushed.
func TestRFC7636_4_6_AVerifierOtherThanTheChallengesIsRefused(t *testing.T) {
	federation, client := registered(t)
	login := newLogin()
	code := authorize(t, federation, client, login)
	login.Verifier = openid.GenerateVerifier()
	_, _, err := client.ExchangeIdentity(t.Context(), login, code)
	providerError(t, err, "invalid_grant")
	if !strings.Contains(federation.IDP().LastError(), "code_verifier") {
		t.Errorf("refused for %q", federation.IDP().LastError())
	}
}

// gemSpec_IDP_Sek A_27713-01, gemSpec_IDP_FD A_23207: the version the JWE header names is the identity's, when both
// sides list it.
func TestA_27713_01_TheVersionOfTheHeaderIsTheIdentitys(t *testing.T) {
	federation, client := registered(t)
	federation.IDP().IssueVersion("2.0.0")
	identity, _, err := login(t, federation, client)
	if err != nil {
		t.Fatal(err)
	}
	if identity.IDTokenVersion != "2.0.0" {
		t.Errorf("version %s", identity.IDTokenVersion)
	}
}

// OpenID Federation 1.1 section 5.1.3: an admitted entity whose statement describes no OpenID provider is refused.
func TestOIDF_AnAdmittedEntityWithoutOpenIDProviderMetadataIsRefused(t *testing.T) {
	federation := oidftest.New(t)
	federation.IDP().NotAnOP()
	rp := relyingParty(t, federation, newKeys(t), nil)
	if _, err := rp.Client(t.Context(), federation.IDP().Issuer()); !errors.Is(err, oidf.ErrNotAnOpenIDProvider) {
		t.Fatalf("err = %v", err)
	}
}

// gemSpec_IDP_Sek A_22989-02 Tabelle 6: the identity carries the claims of the scopes asked for, of the person who
// logged in.
func TestIDPSek_TheIdentityCarriesTheClaimsOfTheScopesAskedFor(t *testing.T) {
	federation := oidftest.New(t)
	scopes := []string{"openid", "urn:telematik:given_name", "urn:telematik:family_name", "urn:telematik:geburtsdatum"}
	rp := relyingParty(t, federation, newKeys(t), func(cfg *oidf.RelyingPartyConfig) {
		cfg.RelyingParty.Scope = strings.Join(scopes, " ")
		cfg.Scopes = scopes
	})
	federation.RegisterRelyingParty(rp.ClientID(), rp.SignEntityStatement)
	client, err := rp.Client(t.Context(), federation.IDP().Issuer())
	if err != nil {
		t.Fatal(err)
	}
	user := oidftest.User{ID: "A123456789", GivenName: "Max", FamilyName: "Muster", Birthdate: "1970-07-01", Subject: "pairwise-1"}
	federation.IDP().SetUser(user)
	identity, _, err := login(t, federation, client)
	if err != nil {
		t.Fatal(err)
	}
	want := oidf.Personal{Subject: user.Subject, GivenName: user.GivenName, FamilyName: user.FamilyName, Birthdate: user.Birthdate}
	if identity.Personal != want || identity.Profession != "" {
		p := identity.Personal
		t.Errorf("sub %q id %q given %q family %q birthdate %q display %q, profession %q", p.Subject, p.ID, p.GivenName, p.FamilyName, p.Birthdate, p.DisplayName, identity.Profession)
	}
}

// fakeClock is a clock a test moves forward, shared by the federation and the relying party.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// registeredAt is registered with the federation and the relying party judging at clock.
func registeredAt(t *testing.T, clock *fakeClock) (*oidftest.Federation, *oidf.RelyingPartyClient) {
	t.Helper()
	federation := oidftest.New(t, oidftest.WithClock(clock.Now))
	rp := relyingParty(t, federation, newKeys(t), func(cfg *oidf.RelyingPartyConfig) { cfg.Clock = clock.Now })
	federation.RegisterRelyingParty(rp.ClientID(), rp.SignEntityStatement)
	client, err := rp.Client(t.Context(), federation.IDP().Issuer())
	if err != nil {
		t.Fatal(err)
	}
	return federation, client
}

// gemSpec_IDP_FedMaster Tabelle 8, servers.md rule 2: a client a host keeps re-checks the IdP list on every call, so an
// IDP the master unlisted is refused once the list kept from before has expired, before anything is sent to it.
func TestFedMaster_IdPList_AKeptClientRefusesAnIDPUnlistedSince(t *testing.T) {
	clock := &fakeClock{now: time.Now()}
	federation, client := registeredAt(t, clock)
	if _, _, err := login(t, federation, client); err != nil {
		t.Fatal(err)
	}
	federation.IDP().Unlist()
	clock.advance(2 * time.Hour)
	sent := federation.Requests("/idp/par") + federation.Requests("/idp/token")
	if _, err := client.AuthenticationURL(t.Context(), newLogin()); !errors.Is(err, oidf.ErrIDPNotAdmitted) {
		t.Fatalf("AuthenticationURL: %v", err)
	}
	if _, _, err := client.ExchangeIdentity(t.Context(), newLogin(), "code"); !errors.Is(err, oidf.ErrIDPNotAdmitted) {
		t.Fatalf("ExchangeIdentity: %v", err)
	}
	if n := federation.Requests("/idp/par") + federation.Requests("/idp/token"); n != sent {
		t.Errorf("%d requests reached the unlisted IDP", n-sent)
	}
}

// Servers rule 15: a client a host keeps does not log in with a signed JWKS past its exp; it fetches the IDP's
// documents anew once the kept ones have expired, and costs no fetch before.
func TestServerRule15_AKeptClientRefetchesAnExpiredSignedJWKS(t *testing.T) {
	clock := &fakeClock{now: time.Now()}
	federation, client := registeredAt(t, clock)
	if _, _, err := login(t, federation, client); err != nil {
		t.Fatal(err)
	}
	if n := federation.Requests("/idp/jwks"); n != 1 {
		t.Fatalf("the signed JWKS fetched %d times", n)
	}
	clock.advance(2 * time.Hour)
	if _, _, err := login(t, federation, client); err != nil {
		t.Fatal(err)
	}
	if n := federation.Requests("/idp/jwks"); n != 2 {
		t.Fatalf("the signed JWKS fetched %d times after it expired, want 2", n)
	}
}

// replicas is a federation with relying parties that are replicas of one entity, and what the IDP has of it: the
// statement it keeps, of whichever replica the test says, as an IDP does until that statement expires.
type replicas struct {
	t          *testing.T
	federation *oidftest.Federation
	kept       []byte
}

func newReplicas(t *testing.T) *replicas {
	return &replicas{t: t, federation: oidftest.New(t)}
}

func (r *replicas) replica(keys oidf.Keys) *oidf.RelyingParty {
	r.t.Helper()
	return relyingParty(r.t, r.federation, keys, nil)
}

// keeps has the IDP keep the statement rp signs now, and register has the master know the keys it names.
func (r *replicas) keeps(rp *oidf.RelyingParty) {
	r.t.Helper()
	signed, err := rp.SignEntityStatement()
	if err != nil {
		r.t.Fatal(err)
	}
	r.kept = signed
}

func (r *replicas) register(rp *oidf.RelyingParty) {
	r.t.Helper()
	r.keeps(rp)
	r.federation.RegisterRelyingParty(rp.ClientID(), func() ([]byte, error) { return r.kept, nil })
}

// login begins at one replica and ends at the other.
func (r *replicas) login(begins, ends *oidf.RelyingParty) error {
	r.t.Helper()
	issuer := r.federation.IDP().Issuer()
	first, err := begins.Client(r.t.Context(), issuer)
	if err != nil {
		return err
	}
	last, err := ends.Client(r.t.Context(), issuer)
	if err != nil {
		return err
	}
	login := newLogin()
	authenticationURL, err := first.AuthenticationURL(r.t.Context(), login)
	if err != nil {
		return err
	}
	redirect, err := r.federation.Authorize(r.t.Context(), authenticationURL)
	if err != nil {
		return err
	}
	_, _, err = last.ExchangeIdentity(r.t.Context(), login, redirect.Query().Get("code"))
	return err
}

// through takes a change of keys through its steps, each a rollout: while one is under way replicas of the step before
// and the step after run beside each other, and the IDP has the statement of either.
func (r *replicas) through(steps ...oidf.Keys) {
	r.t.Helper()
	before := r.replica(steps[0])
	r.register(before)
	for i, keys := range steps[1:] {
		after := r.replica(keys)
		for name, kept := range map[string]*oidf.RelyingParty{"before": before, "after": after} {
			r.keeps(kept)
			for _, pair := range [][2]*oidf.RelyingParty{{before, after}, {after, before}, {after, after}} {
				if err := r.login(pair[0], pair[1]); err != nil {
					r.t.Errorf("step %d, the IDP with the statement of %s: %v (%s)", i+1, name, err, r.federation.IDP().LastError())
				}
			}
		}
		// The master learns the keys of a step before the next one begins.
		r.register(after)
		before = after
	}
}

// gemSpec_IDP_FD A_28209: an ID token encrypted to the key of the last statement is decrypted after the change, and
// one encrypted to the new key by a replica that does not publish it yet.
func TestA_28209_TheIDTokenKeyChangesWithoutALoginThatFails(t *testing.T) {
	first, second := newKeys(t), newKeys(t)
	old, next := oidf.DecryptionKey{Key: first.Decrypt, KID: "enc"}, oidf.DecryptionKey{Key: second.Decrypt, KID: "enc-2"}
	known, used, gone := first, first, first
	known.DecryptBeside = []oidf.DecryptionKey{next}
	used.Decrypt, used.DecryptKID, used.DecryptBeside = next.Key, next.KID, []oidf.DecryptionKey{old}
	gone.Decrypt, gone.DecryptKID = next.Key, next.KID
	r := newReplicas(t)
	r.through(first, known, used)

	// Once the last statement with the old key has expired, it can go; before that a login would fail.
	last := r.replica(gone)
	r.keeps(r.replica(known))
	if err := r.login(last, last); !errors.Is(err, oidf.ErrIDTokenEncryption) {
		t.Errorf("an ID token to a key that is gone: %v", err)
	}
	r.keeps(last)
	if err := r.login(last, last); err != nil {
		t.Error(err)
	}
}

// gemSpec_IDP_FD A_23183, RFC 8705 section 2.2: the next client certificate is registered before it is presented, the
// last one as long as a replica may present it.
func TestA_23183_TheClientCertificateChangesWithoutALoginThatFails(t *testing.T) {
	first, second := newKeys(t), newKeys(t)
	announced, used, gone := first, first, first
	announced.ClientBeside = []oidf.ClientCertificate{{Leaf: second.Client.Leaf, KID: "client-2"}}
	used.Client, used.ClientKID = second.Client, "client-2"
	gone.Client, gone.ClientKID = second.Client, "client-2"
	used.ClientBeside = []oidf.ClientCertificate{{Leaf: first.Client.Leaf, KID: "client"}}
	newReplicas(t).through(announced, used, gone)

	r := newReplicas(t)
	r.register(r.replica(first))
	if err := r.login(r.replica(gone), r.replica(gone)); err == nil {
		t.Error("an IDP took a certificate its statement does not name")
	}
}

// gemSpec_IDP_FedMaster A_28859: the next signing key is in the statement before it signs, so that the master knows it
// when the first statement signed with it comes.
func TestA_28859_TheSigningKeyChangesWithoutALoginThatFails(t *testing.T) {
	first, second := newKeys(t), newKeys(t)
	announced, used, gone := first, first, first
	announced.SignBeside = []oidf.PublicKey{{Key: second.Sign.Public(), KID: "sign-2"}}
	used.Sign, used.SignKID, gone.Sign, gone.SignKID = second.Sign, "sign-2", second.Sign, "sign-2"
	used.SignBeside = []oidf.PublicKey{{Key: first.Sign.Public(), KID: "sign"}}
	newReplicas(t).through(announced, used, gone)

	r := newReplicas(t)
	r.register(r.replica(first))
	r.keeps(r.replica(used))
	if err := r.login(r.replica(used), r.replica(used)); err == nil {
		t.Error("a statement signed with a key the master does not know was taken")
	}
}

// A key of a change is held to what the ones in use are held to, and every kid names one key.
func TestErrKeys_TheKeysOfAChange(t *testing.T) {
	federation := oidftest.New(t)
	other := newKeys(t)
	for name, change := range map[string]func(*oidf.Keys){
		"a public key without a kid": func(k *oidf.Keys) { k.SignBeside = []oidf.PublicKey{{Key: other.Sign.Public()}} },
		"the kid of the signing key": func(k *oidf.Keys) { k.SignBeside = []oidf.PublicKey{{Key: other.Sign.Public(), KID: "sign"}} },
		"a kid of another purpose":   func(k *oidf.Keys) { k.DecryptBeside = []oidf.DecryptionKey{{Key: other.Decrypt, KID: "client"}} },
		"no public key":              func(k *oidf.Keys) { k.SignBeside = []oidf.PublicKey{{KID: "next"}} },
		"no ID token key":            func(k *oidf.Keys) { k.DecryptBeside = []oidf.DecryptionKey{{KID: "next"}} },
		"no certificate":             func(k *oidf.Keys) { k.ClientBeside = []oidf.ClientCertificate{{KID: "next"}} },
	} {
		keys := newKeys(t)
		change(&keys)
		cfg := &oidf.RelyingPartyConfig{}
		relyingPartyConfig := func(c *oidf.RelyingPartyConfig) { *cfg = *c }
		relyingParty(t, federation, newKeys(t), relyingPartyConfig)
		if _, err := oidf.New(t.Context(), cfg, keys); !errors.Is(err, oidf.ErrKeys) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
