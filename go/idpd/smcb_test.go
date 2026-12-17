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

package idpd_test

import (
	"crypto/ecdsa"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gematik/zero-lab/go/brainpool"
	"github.com/gematik/zero-lab/go/brainpool/private"
	"github.com/gematik/zero-lab/go/idpd"
	"github.com/gematik/zero-lab/go/openid"
	"github.com/gematik/zero-lab/go/pkcs12"
)

// TestIDPD_SMCB authenticates against the gematik IDP-Dienst (reference env) using a real
// SMC-B identity loaded from a PKCS#12 file. It is env-guarded and skips unless an SMC-B P12 and
// the IDP client config are provided. This exercises the full Brainpool path end to end,
// including the JOSE in brainpool/josebp (sign/verify/JWE/JWK).
//
// Required env:
//
//	IDPD_SMCB_P12           path to the SMC-B .p12/.pfx file
//	IDPD_CLIENT_ID          registered client id at the IDP
//	IDPD_BASE_URL           IDP base URL (reference)
//	IDPD_REDIRECT_URI       client redirect URI
//	IDPD_SCOPE              space-separated scopes
//
// Optional:
//
//	IDPD_SMCB_P12_PASSWORD  P12 password (default "00")
//	IDPD_TRUST_BUNDLE_PATH  bundle from `ti pki trust export`; without it the material is downloaded
func TestIDPD_SMCB(t *testing.T) {
	p12Path := os.Getenv("IDPD_SMCB_P12")
	if p12Path == "" {
		t.Skip("IDPD_SMCB_P12 not set — skipping SMC-B gematik IDP test")
	}
	if os.Getenv("IDPD_CLIENT_ID") == "" {
		t.Skip("IDPD_CLIENT_ID not set — skipping (IDP client config required)")
	}
	password := os.Getenv("IDPD_SMCB_P12_PASSWORD")
	if password == "" {
		password = "00"
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug})))

	prk, cert, err := loadSMCBAuthIdentity(p12Path, password)
	if err != nil {
		t.Fatalf("load SMC-B AUT identity from %s: %v", p12Path, err)
	}
	t.Logf("SMC-B AUT identity: subject=%q curve=%s", cert.Subject.String(), prk.Curve.Params().Name)

	trust := mustLiveTrust(t)
	cfg := idpd.ClientConfig{
		UserAgent:   "zero-lab-testcase",
		Environment: idpd.EnvironmentReference,
		Trust:       trust,
		BaseURL:     os.Getenv("IDPD_BASE_URL"),
		ClientID:    os.Getenv("IDPD_CLIENT_ID"),
		RedirectURI: os.Getenv("IDPD_REDIRECT_URI"),
		Scopes:      strings.Split(os.Getenv("IDPD_SCOPE"), " "),
	}
	client, err := idpd.NewClientFromConfig(cfg, mustWebClient(t))
	if err != nil {
		t.Fatal(err)
	}

	verifier := openid.GenerateVerifier()
	authURL, err := client.AuthenticationURL(t.Context(), openid.Login{State: "state", Nonce: "nonce", Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}

	authenticator, err := idpd.NewAuthenticator(idpd.AuthenticatorConfig{
		IDP:        client.IDP,
		Trust:      trust,
		SignerFunc: idpd.SignWithSoftkey(prk, cert),
	}, mustWebClient(t))
	if err != nil {
		t.Fatal(err)
	}

	codeRedirectURL, err := authenticator.Authenticate(authURL)
	if err != nil {
		t.Fatalf("authenticate with SMC-B: %v", err)
	}

	tokenResponse, err := client.Exchange(t.Context(), openid.Login{Nonce: "nonce", Verifier: verifier}, codeRedirectURL.Code)
	if err != nil {
		t.Fatalf("exchange code for identity: %v", err)
	}

	claims := make(map[string]any)
	if err := tokenResponse.Claims(&claims); err != nil {
		t.Fatal(err)
	}

	report := buildSMCBReport(smcbReportData{
		p12Path:  p12Path,
		cert:     cert,
		curve:    prk.Curve.Params().Name,
		baseURL:  cfg.BaseURL,
		clientID: cfg.ClientID,
		scope:    strings.Join(cfg.Scopes, " "),
		claims:   claims,
		idToken:  tokenResponse.IDTokenRaw,
	})
	t.Logf("\n%s", report)

	reportPath := os.Getenv("IDPD_SMCB_REPORT")
	if reportPath == "" {
		reportPath = filepath.Join("test-reports", fmt.Sprintf("smcb-%s.md", time.Now().UTC().Format("20060102-150405")))
	}
	if dir := filepath.Dir(reportPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil { //nolint:gosec // the gated test's operator names this path in IDPD_SMCB_REPORT
			t.Logf("warning: failed to create report dir %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(reportPath, []byte(report), 0o600); err != nil { //nolint:gosec // the gated test's operator names this path in IDPD_SMCB_REPORT
		t.Logf("warning: failed to write report to %s: %v", reportPath, err)
	} else {
		t.Logf("test report written to %s", reportPath)
	}
}

type smcbReportData struct {
	p12Path  string
	cert     *x509.Certificate
	curve    string
	baseURL  string
	clientID string
	scope    string
	claims   map[string]any
	idToken  string
}

// buildSMCBReport renders a human-reviewable Markdown report of the SMC-B authentication run.
func buildSMCBReport(d smcbReportData) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# idpd SMC-B authentication — test report\n\n")
	fmt.Fprintf(&b, "_Generated %s_\n\n", time.Now().UTC().Format(time.RFC3339))

	fmt.Fprintf(&b, "## SMC-B identity (PKCS#12)\n\n")
	fmt.Fprintf(&b, "- File: `%s`\n", d.p12Path)
	fmt.Fprintf(&b, "- Subject CN: %s\n", d.cert.Subject.CommonName)
	fmt.Fprintf(&b, "- Organization: %s\n", strings.Join(d.cert.Subject.Organization, ", "))
	fmt.Fprintf(&b, "- Telematik-ID (subject serial): %s\n", d.cert.Subject.SerialNumber)
	fmt.Fprintf(&b, "- Signing curve: %s\n", d.curve)
	fmt.Fprintf(&b, "- Certificate validity: %s – %s\n", d.cert.NotBefore.Format("2006-01-02"), d.cert.NotAfter.Format("2006-01-02"))
	fmt.Fprintf(&b, "- Issuer CN: %s\n\n", d.cert.Issuer.CommonName)

	fmt.Fprintf(&b, "## Authentication flow\n\n")
	fmt.Fprintf(&b, "- IDP: `%s` (reference)\n", d.baseURL)
	fmt.Fprintf(&b, "- Client: `%s`\n", d.clientID)
	fmt.Fprintf(&b, "- Scope: `%s`\n", d.scope)
	for _, step := range []string{
		"Loaded SMC-B AUT identity from PKCS#12",
		"Built authorization URL",
		"Signed the IDP challenge (BP256R1 via brainpool/josebp)",
		"Received the authorization code",
		"Exchanged the code for an identity token",
		"Parsed the identity claims",
	} {
		fmt.Fprintf(&b, "- [x] %s\n", step)
	}

	fmt.Fprintf(&b, "\n## Identity claims\n\n| Claim | Value |\n|---|---|\n")
	order := []string{
		"iss", "aud", "azp", "sub", "display_name", "given_name", "family_name",
		"organizationName", "organizationIK", "idNummer", "professionOID",
		"acr", "amr", "auth_time", "iat", "exp", "nonce", "jti",
	}
	seen := map[string]bool{}
	for _, k := range order {
		if v, ok := d.claims[k]; ok {
			fmt.Fprintf(&b, "| `%s` | %s |\n", k, formatClaimValue(k, v))
			seen[k] = true
		}
	}
	var rest []string
	for k := range d.claims {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		fmt.Fprintf(&b, "| `%s` | %s |\n", k, formatClaimValue(k, d.claims[k]))
	}

	if d.idToken != "" {
		fmt.Fprintf(&b, "\n## Identity token (id_token, decrypted JWT)\n\n```\n%s\n```\n", d.idToken)
	}

	fmt.Fprintf(&b, "\n## Result: ✅ PASS\n")
	return b.String()
}

func formatClaimValue(key string, v any) string {
	if f, ok := v.(float64); ok {
		switch key {
		case "auth_time", "iat", "exp", "nbf":
			return fmt.Sprintf("%d (%s)", int64(f), time.Unix(int64(f), 0).UTC().Format(time.RFC3339))
		}
	}
	switch val := v.(type) {
	case nil:
		return "—"
	case float64:
		if val == float64(int64(val)) {
			return strconv.FormatInt(int64(val), 10)
		}
		return fmt.Sprintf("%v", val)
	case []any:
		parts := make([]string, len(val))
		for i, e := range val {
			parts[i] = fmt.Sprintf("%v", e)
		}
		return strings.Join(parts, ", ")
	default:
		return fmt.Sprintf("%v", val)
	}
}

// loadSMCBAuthIdentity loads the authentication (AUT) identity from an SMC-B PKCS#12 file: the
// EC certificate with KeyUsage digitalSignature (and not contentCommitment, which marks OSIG),
// plus its matching Brainpool private key. The repo's brainpool parsers are used because stdlib
// crypto/x509 does not know the Brainpool curves.
func loadSMCBAuthIdentity(path, password string) (*ecdsa.PrivateKey, *x509.Certificate, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the gated test's operator names this file in IDPD_SMCB_P12
	if err != nil {
		return nil, nil, err
	}
	bags, err := pkcs12.Decode(data, []byte(password))
	if err != nil {
		return nil, nil, fmt.Errorf("decode pkcs12: %w", err)
	}

	// Parse every private key (Brainpool-aware).
	var keys []*ecdsa.PrivateKey
	for _, kb := range bags.PrivateKeys {
		raw, err := private.ParsePKCS8PrivateKey(kb.Raw)
		if err != nil {
			continue
		}
		if k, ok := raw.(*ecdsa.PrivateKey); ok {
			keys = append(keys, k)
		}
	}

	for _, cb := range bags.Certificates {
		cert, err := brainpool.ParseCertificate(cb.Raw)
		if err != nil {
			continue // CA / unparseable
		}
		// AUT: digitalSignature set, contentCommitment (OSIG) not set.
		if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			continue
		}
		if cert.KeyUsage&x509.KeyUsageContentCommitment != 0 {
			continue
		}
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			continue
		}
		for _, k := range keys {
			if k.PublicKey.Equal(pub) {
				return k, cert, nil
			}
		}
	}
	return nil, nil, fmt.Errorf("no AUT identity (EC digitalSignature cert + matching key) found in %s", path)
}
