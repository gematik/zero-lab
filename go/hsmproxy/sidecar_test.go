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

package hsmproxy

import (
	"os"
	"testing"
)

// TASK-450 #1, gated (just hsmproxy-sidecar-test): Wrap, Unwrap with associated data, and a
// signer, against rust/ti-hsm-proxy in its simulator mode with the keys of its keys.json,
// whose key_ids follow A_28831.
func TestTASK450TheSidecarInItsSimulatorMode(t *testing.T) {
	target := os.Getenv("HSMPROXY_TEST_TARGET")
	if target == "" {
		t.Skip("HSMPROXY_TEST_TARGET not set: just hsmproxy-sidecar-test")
	}
	exercise(t, client(t, Config{Target: target}))
}
