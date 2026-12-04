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

package zaddy

import (
	"bytes"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"
	"testing"
)

// Server rule 27: a secret file that group or others can write stops the start, naming the file and its mode.
func TestServerRule27_ASecretFileOthersCanWriteIsRefused(t *testing.T) {
	for _, mode := range []uint32{0o620, 0o602, 0o666, 0o777} {
		err := secretFileMode(nil, "/run/secrets/key", fs.FileMode(mode))
		if err == nil || !strings.Contains(err.Error(), "/run/secrets/key") || !strings.Contains(err.Error(), fmt.Sprintf("%#o", mode)) {
			t.Errorf("%#o: %v", mode, err)
		}
	}
}

// Server rule 27: a secret file that others can read is a warning naming the file and its mode; one only its owner
// and group read is quiet.
func TestServerRule27_ASecretFileOthersCanReadIsAWarning(t *testing.T) {
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	for _, mode := range []uint32{0o400, 0o440, 0o600, 0o640} {
		if err := secretFileMode(nil, "/run/secrets/key", fs.FileMode(mode)); err != nil {
			t.Errorf("%#o: %v", mode, err)
		}
	}
	if logged.Len() != 0 {
		t.Errorf("warned: %s", logged.String())
	}
	if err := secretFileMode(nil, "/run/secrets/key", fs.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}
	if line := logged.String(); !strings.Contains(line, "level=WARN") || !strings.Contains(line, "/run/secrets/key") || !strings.Contains(line, "0644") {
		t.Errorf("logged %q", line)
	}
}
