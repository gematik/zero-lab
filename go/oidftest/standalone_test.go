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
	"testing"

	"github.com/gematik/zero-lab/go/oidftest"
)

// TestTask520_AStandaloneFederationIsNamedByAnHTTPSURL holds Standalone to a public URL of https and a host, a
// name or an address, with nothing below it.
func TestTask520_AStandaloneFederationIsNamedByAnHTTPSURL(t *testing.T) {
	for _, refused := range []string{"", "http://oidftest.example", "https://", "https://oidftest.example/fed", "https://user@oidftest.example"} {
		if _, err := oidftest.Standalone(oidftest.StandaloneConfig{PublicURL: refused}); err == nil {
			t.Errorf("%q was taken", refused)
		}
	}
	if _, err := oidftest.Standalone(oidftest.StandaloneConfig{PublicURL: "https://10.0.0.1:8443"}); err != nil {
		t.Errorf("an IP address was refused: %v", err)
	}
	federation, err := oidftest.Standalone(oidftest.StandaloneConfig{PublicURL: "https://oidftest.example:8443"})
	if err != nil {
		t.Fatal(err)
	}
	if federation.MasterURL() != "https://oidftest.example:8443" || federation.IDP().Issuer() != "https://oidftest.example:8443/idp" {
		t.Errorf("entity identifiers %s and %s", federation.MasterURL(), federation.IDP().Issuer())
	}
}
