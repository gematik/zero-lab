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

package epa

import (
	"regexp"
	"testing"
)

// A_22470-06: x-useragent is a client ID of up to 20 characters of [a-zA-Z0-9-], "/", and a version of up to 15
// characters of [a-zA-Z0-9.-], whatever version the binary was built with.
func TestA22470XUserAgentFitsWhateverTheVersion(t *testing.T) {
	format := regexp.MustCompile(`^[a-zA-Z0-9-]{1,20}/[a-zA-Z0-9.-]{1,15}$`)
	for version, want := range map[string]string{
		"0.29.1":                            "0.29.1",
		"0.29.1-dev.81e086a":                "0.29.1-dev",
		"0.0.0-20261204101500-81e086a1b2c3": "0.0.0",
		"1.2.3+dirty":                       "1.2.3-dirty",
		"0123456789abcdefghij":              "0123456789abcde",
		"":                                  "dev",
		"dev":                               "dev",
	} {
		got := headerVersion(version)
		if got != want {
			t.Errorf("%q: %q, want %q", version, got, want)
		}
		if header := clientID + "/" + got; !format.MatchString(header) {
			t.Errorf("%q breaks the format", header)
		}
	}
	if !format.MatchString(UserAgent) {
		t.Errorf("UserAgent %q breaks the format", UserAgent)
	}
}
