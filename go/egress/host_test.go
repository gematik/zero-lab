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

package egress

import (
	"bytes"
	"encoding/json/v2"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"
)

// servers.md rule 24: the host sets each revocation source's share as a duration within (0, 30 s]; unset is the
// default, anything else stops the start with the variable's name.
func TestServerRule24_RevocationTimeoutsComeFromTheHostWithinBounds(t *testing.T) {
	env := func(values map[string]string) func(string) string {
		return func(name string) string { return values[name] }
	}
	ocsp, crl, err := RevocationTimeoutsFromHost(env(nil), "X_OCSP", "X_CRL")
	if err != nil || ocsp != 0 || crl != 0 {
		t.Fatalf("unset: %v %v %v", ocsp, crl, err)
	}
	ocsp, crl, err = RevocationTimeoutsFromHost(env(map[string]string{"X_OCSP": "2500ms", "X_CRL": "30s"}), "X_OCSP", "X_CRL")
	if err != nil || ocsp != 2500*time.Millisecond || crl != 30*time.Second {
		t.Fatalf("set: %v %v %v", ocsp, crl, err)
	}
	for _, bad := range []string{"3", "soon", "0s", "-1s", "31s"} {
		_, _, err := RevocationTimeoutsFromHost(env(map[string]string{"X_CRL": bad}), "X_OCSP", "X_CRL")
		if err == nil || !strings.Contains(err.Error(), "X_CRL") {
			t.Errorf("%q: err = %v, want a refusal naming X_CRL", bad, err)
		}
	}
}

// servers.md rule 24: a request timeout must leave time beyond the revocation fetches, or a silent responder would
// end every request before the profile's verdict.
func TestServerRule24_TheEgressClientsTimeoutExceedsTheRevocationFetches(t *testing.T) {
	opts := Options{OCSPTimeout: 2 * time.Second, CRLTimeout: 3 * time.Second}
	if _, err := NewClient(5*time.Second, opts); err == nil {
		t.Fatal("a timeout equal to the revocation budget is accepted")
	}
	if _, err := NewClient(6*time.Second, opts); err != nil && !strings.Contains(err.Error(), "root") {
		t.Fatalf("a timeout beyond the budget: %v", err)
	}
}

// servers.md rule 7: the options are reported with the timeouts in effect and the proxy without its credentials.
func TestServerRule7_TheOptionsAreReportedWithoutCredentials(t *testing.T) {
	proxy := &Proxy{HTTPS: &url.URL{Scheme: "http", Host: "proxy.example:3128"}, Credentials: url.UserPassword("user", "secret")}
	var out bytes.Buffer
	slog.New(slog.NewJSONHandler(&out, nil)).Info("egress", "options", Options{Proxy: proxy, CRLTimeout: 7 * time.Second})
	var line struct {
		Options struct {
			Proxy       string `json:"proxy"`
			OCSPTimeout int64  `json:"ocsp_timeout"`
			CRLTimeout  int64  `json:"crl_timeout"`
		} `json:"options"`
	}
	if err := json.Unmarshal(out.Bytes(), &line); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "secret") || !strings.Contains(line.Options.Proxy, "proxy.example:3128") {
		t.Errorf("proxy reported as %q", line.Options.Proxy)
	}
	if time.Duration(line.Options.OCSPTimeout) != DefaultOCSPTimeout || time.Duration(line.Options.CRLTimeout) != 7*time.Second {
		t.Errorf("timeouts reported as %v and %v", time.Duration(line.Options.OCSPTimeout), time.Duration(line.Options.CRLTimeout))
	}
}

// servers.md rule 14 and TLSV-044: a server accepted with revocation_unavailable and a refused one are logged at
// Warn with the host and the code; a plain acceptance only at Debug.
func TestServerRule14_VerdictsAreLoggedByWhatTheHostMustSee(t *testing.T) {
	var out bytes.Buffer
	observe := LogVerdicts(slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})))
	observe("a.example", Verdict{Code: Valid, Detail: "valid without a revocation status", Warnings: []string{WarningRevocationUnavailable}})
	observe("b.example", Verdict{Code: Revoked, Detail: "revoked (OCSP)"})
	observe("c.example", Verdict{Code: Valid, Detail: "valid"})
	type entry struct {
		Level    string   `json:"level"`
		Msg      string   `json:"msg"`
		Host     string   `json:"host"`
		Code     string   `json:"code"`
		Warnings []string `json:"warnings"`
	}
	var got []entry
	for line := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
		var e entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		got = append(got, e)
	}
	if len(got) != 3 {
		t.Fatalf("%d lines", len(got))
	}
	if got[0].Level != "WARN" || got[0].Host != "a.example" || len(got[0].Warnings) != 1 || got[0].Warnings[0] != WarningRevocationUnavailable {
		t.Errorf("accepted with a warning: %+v", got[0])
	}
	if got[1].Level != "WARN" || got[1].Code != string(Revoked) || got[1].Msg != "egress: server refused" {
		t.Errorf("refused: %+v", got[1])
	}
	if got[2].Level != "DEBUG" {
		t.Errorf("accepted: %+v", got[2])
	}
}

// servers.md rules 7, 14 and 30: a host's options carry its proxy, its timeouts and a log of every verdict, so a
// server accepted with revocation_unavailable reaches the host's log.
func TestServerRule14_TheHostsOptionsLogTheVerdicts(t *testing.T) {
	values := map[string]string{
		"HTTPS_PROXY":                       "http://proxy.example:3128",
		"PEP_EGRESS_PROXY_CREDENTIALS_PATH": "/run/secrets/proxy",
		"PEP_EGRESS_OCSP_TIMEOUT":           "2s",
	}
	readFile := func(name string) ([]byte, error) {
		if name != "/run/secrets/proxy" {
			t.Fatalf("read %s", name)
		}
		return []byte("user:secret\n"), nil
	}
	var out bytes.Buffer
	opts, err := OptionsFromHost(func(name string) string { return values[name] }, readFile, HostVariables("PEP"), slog.New(slog.NewJSONHandler(&out, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if opts.Proxy == nil || opts.Proxy.Credentials == nil || opts.OCSPTimeout != 2*time.Second || opts.crlTimeout() != DefaultCRLTimeout {
		t.Fatalf("options %+v", opts)
	}
	opts.Observe("a.example", Verdict{Code: Valid, Warnings: []string{WarningRevocationUnavailable}})
	if !strings.Contains(out.String(), `"host":"a.example"`) || !strings.Contains(out.String(), WarningRevocationUnavailable) {
		t.Fatalf("log %s", out.String())
	}

	values["PEP_EGRESS_CRL_TIMEOUT"] = "1h"
	if _, err := OptionsFromHost(func(name string) string { return values[name] }, readFile, HostVariables("PEP"), slog.Default()); err == nil {
		t.Fatal("an hour's CRL timeout is accepted")
	}
}
