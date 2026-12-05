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
	"strings"
	"testing"
	"time"
)

// servers.md rule 24: the host sets each revocation source's share as a duration within (0, 30 s]; unset is the
// default, anything else stops the start with the variable's name.
func TestServerRule24_RevocationTimeoutsComeFromTheHostWithinBounds(t *testing.T) {
	names := HostNames{OCSPTimeout: "X_OCSP", CRLTimeout: "X_CRL"}
	fromHost := func(values map[string]string) (Options, error) {
		getenv, readFile := hostEnv(values)
		return OptionsFromHost(getenv, readFile, names, slog.Default())
	}
	opts, err := fromHost(nil)
	if err != nil || opts.OCSPTimeout != 0 || opts.ocspTimeout() != 3*time.Second || opts.crlTimeout() != 5*time.Second {
		t.Fatalf("unset: %+v, %v", opts, err)
	}
	opts, err = fromHost(map[string]string{"X_OCSP": "2500ms", "X_CRL": "30s"})
	if err != nil || opts.ocspTimeout() != 2500*time.Millisecond || opts.crlTimeout() != 30*time.Second {
		t.Fatalf("set: %+v, %v", opts, err)
	}
	for _, bad := range []string{"3", "soon", "0s", "-1s", "31s"} {
		if _, err := fromHost(map[string]string{"X_CRL": bad}); err == nil || !strings.Contains(err.Error(), "X_CRL") {
			t.Errorf("%q: err = %v, want a refusal naming X_CRL", bad, err)
		}
	}
}

// servers.md rules 7 and 30: the options are reported with the timeouts in effect and the proxy in effect, without
// its credentials.
func TestServerRule7_TheOptionsAreReportedWithoutCredentials(t *testing.T) {
	getenv, readFile := hostEnv(map[string]string{
		"HTTPS_PROXY": "http://proxy.example:3128", "X_PATH": "/run/secrets/proxy", "X_CRL": "7s",
	})
	opts, err := OptionsFromHost(getenv, readFile, HostNames{ProxyCredentialsPath: "X_PATH", CRLTimeout: "X_CRL"}, slog.Default())
	if err != nil || opts.proxy == nil || opts.proxy.credentials == nil {
		t.Fatalf("options %+v, %v", opts, err)
	}
	var out bytes.Buffer
	slog.New(slog.NewJSONHandler(&out, nil)).Info("egress", "options", opts)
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
	if strings.Contains(out.String(), "s3cret") || strings.Contains(out.String(), "svc") || !strings.Contains(line.Options.Proxy, "proxy.example:3128") {
		t.Errorf("proxy reported as %q", line.Options.Proxy)
	}
	if ocsp, crl := time.Duration(line.Options.OCSPTimeout), time.Duration(line.Options.CRLTimeout); ocsp != defaultOCSPTimeout || crl != 7*time.Second {
		t.Errorf("timeouts reported as %v and %v", ocsp, crl)
	}
	if none := (Options{}).LogValue().Group()[0].Value.String(); none != "none" {
		t.Errorf("no proxy reported as %q", none)
	}
}

// servers.md rule 14 and TLSV-044: a host's options log every verdict, so a server accepted with
// revocation_unavailable and a refused one reach the host's log at Warn with the host and the code; a plain
// acceptance only at Debug. A host that gives no logger gets no options.
func TestServerRule14_VerdictsAreLoggedByWhatTheHostMustSee(t *testing.T) {
	var out bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	getenv, readFile := hostEnv(nil)
	opts, err := OptionsFromHost(getenv, readFile, HostVariables("PEP"), logger)
	if err != nil {
		t.Fatal(err)
	}
	opts.Observe("a.example", Verdict{Code: Valid, Detail: "valid without a revocation status", Warnings: []string{WarningRevocationUnavailable}})
	opts.Observe("b.example", Verdict{Code: Revoked, Detail: "revoked (OCSP)"})
	opts.Observe("c.example", Verdict{Code: Valid, Detail: "valid"})
	type entry struct {
		Level    string   `json:"level"`
		Msg      string   `json:"msg"`
		Host     string   `json:"host"`
		Code     string   `json:"code"`
		Warnings []string `json:"warnings"`
	}
	var got []entry
	for line := range strings.Lines(out.String()) {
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
	if _, err := OptionsFromHost(getenv, readFile, HostVariables("PEP"), nil); err == nil {
		t.Error("options without a logger")
	}
}

// servers.md rules 7, 14 and 30: a host's options carry its proxy with the credentials of its file, its timeouts
// and a log of every verdict, under the names its prefix gives the variables.
func TestServerRule14_TheHostsOptionsLogTheVerdicts(t *testing.T) {
	values := map[string]string{
		"HTTPS_PROXY":                       "http://proxy.example:3128",
		"PEP_EGRESS_PROXY_CREDENTIALS_PATH": "/run/secrets/proxy",
		"PEP_EGRESS_OCSP_TIMEOUT":           "2s",
	}
	getenv, readFile := hostEnv(values)
	var out bytes.Buffer
	opts, err := OptionsFromHost(getenv, readFile, HostVariables("PEP"), slog.New(slog.NewJSONHandler(&out, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if opts.proxy == nil || opts.proxy.credentials == nil || opts.OCSPTimeout != 2*time.Second || opts.crlTimeout() != defaultCRLTimeout {
		t.Fatalf("options %+v", opts)
	}
	opts.Observe("a.example", Verdict{Code: Valid, Warnings: []string{WarningRevocationUnavailable}})
	if !strings.Contains(out.String(), `"host":"a.example"`) || !strings.Contains(out.String(), WarningRevocationUnavailable) {
		t.Fatalf("log %s", out.String())
	}

	values["PEP_EGRESS_CRL_TIMEOUT"] = "1h"
	if _, err := OptionsFromHost(getenv, readFile, HostVariables("PEP"), slog.Default()); err == nil {
		t.Fatal("an hour's CRL timeout is accepted")
	}
}
