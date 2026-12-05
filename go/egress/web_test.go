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
	"crypto/x509"
	"encoding/json/v2"
	"slices"
	"testing"
	"time"
)

// TLSV-020, TLSV-021, TLSV-022, TLSV-023, TLSV-024, TLSV-040, TLSV-041, TLSV-042, TLSV-043, TLSV-044 and
// TLSV-045: every web case of the corpus ends in the code it expects, with the case's root standing in for
// the system store and its OCSP answer and CRL as the network.
func TestTLSV040TheWebCasesAreJudgedAsTheCorpusSays(t *testing.T) {
	var manifest struct {
		Trust map[string]struct {
			Profile string   `json:"profile"`
			Roots   []string `json:"roots"`
		} `json:"trust"`
		Cases []struct {
			Name          string   `json:"name"`
			Trust         string   `json:"trust"`
			Chain         []string `json:"chain"`
			Host          string   `json:"host"`
			At            string   `json:"at"`
			StapledOCSP   *string  `json:"stapled_ocsp"`
			ResponderOCSP *string  `json:"responder_ocsp"`
			CRL           *string  `json:"crl"`
			Expect        string   `json:"expect"`
			Warnings      []string `json:"warnings"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(corpusFile(t, "manifest.json"), &manifest); err != nil {
		t.Fatal(err)
	}
	optional := func(name *string) []byte {
		if name == nil {
			return nil
		}
		return corpusFile(t, *name)
	}
	judged := 0
	for _, c := range manifest.Cases {
		trust := manifest.Trust[c.Trust]
		if trust.Profile != "web" {
			continue
		}
		judged++
		t.Run(c.Name, func(t *testing.T) {
			when, err := time.Parse(time.RFC3339, c.At)
			if err != nil {
				t.Fatal(err)
			}
			var roots []*x509.Certificate
			for _, der := range corpusChain(t, trust.Roots...) {
				root, err := x509.ParseCertificate(der)
				if err != nil {
					t.Fatal(err)
				}
				roots = append(roots, root)
			}
			fetch := &network{ocsp: optional(c.ResponderOCSP), crl: optional(c.CRL)}
			verdict := NewWebCheck(roots).verify(t.Context(), corpusChain(t, c.Chain...), c.Host, optional(c.StapledOCSP), when, fetch)
			if string(verdict.Code) != c.Expect {
				t.Errorf("code %s, expected %s: %s", verdict.Code, c.Expect, verdict.Detail)
			}
			if !slices.Equal(verdict.Warnings, c.Warnings) {
				t.Errorf("warnings %q, expected %q", verdict.Warnings, c.Warnings)
			}
			// TLSV-050: an accepted verdict is reused unless it rests on no revocation status.
			restsOnStatus := verdict.Valid() && !slices.Contains(verdict.Warnings, WarningRevocationUnavailable)
			if restsOnStatus != verdict.ReusableUntil.After(when) {
				t.Errorf("reusable until %s, valid %v, warnings %q", verdict.ReusableUntil, verdict.Valid(), verdict.Warnings)
			}
		})
	}
	if judged < 20 {
		t.Fatalf("only %d web cases", judged)
	}
}

// TLSV-041: RSA from 3000 bits is admitted, 2048 to 2999 bits phased out, anything smaller refused;
// TLSV-042's CA floor is the same 2048.
func TestTLSV041RSABelow3000IsPhasedOutAndBelow2048Refused(t *testing.T) {
	for _, c := range []struct {
		key                   key
		admissible, phasedOut bool
	}{
		{key{bits: 1024}, false, false},
		{key{bits: 2047}, false, false},
		{key{bits: 2048}, true, true},
		{key{bits: 2999}, true, true},
		{key{bits: 3000}, true, false},
		{key{bits: 4096}, true, false},
		{key{curve: "P-256"}, true, false},
		{key{curve: "P-384"}, true, false},
		{key{curve: "P-521"}, false, false},
		{key{}, false, false},
	} {
		if c.key.admissible() != c.admissible || (c.key.admissible() && c.key.phasedOut()) != c.phasedOut {
			t.Errorf("%s: admissible %v, phased out %v", c.key, c.key.admissible(), c.key.phasedOut())
		}
	}
}
