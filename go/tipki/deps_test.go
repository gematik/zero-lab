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

package tipki

import (
	"os/exec"
	"strings"
	"testing"
)

// tipki verifies and never signs, so no package of it builds go/brainpool's
// code for private keys: its package private and the constant-time core under
// internal. No external requirement states this; it keeps what an auditor of
// a verifier reads to go/brainpool's root package. The go command lists what
// the packages compile, tests left out.
func TestTipkiBuildsNoPrivateKeyCode(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "./...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	const module = "github.com/gematik/zero-lab/go/brainpool/"
	deps := strings.Fields(string(out))
	if len(deps) == 0 {
		t.Fatal("go list named no package")
	}
	for _, dep := range deps {
		if dep == module+"private" || strings.HasPrefix(dep, module+"internal/") {
			t.Errorf("tipki compiles %s", dep)
		}
	}
}
