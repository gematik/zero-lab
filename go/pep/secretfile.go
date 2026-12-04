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

package pep

import (
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"runtime"
)

// secretFileMode is the start check of servers.md rule 27 for a secret file: one that group or others can write is
// refused, as someone other than the platform could have replaced it; one that others can read is a warning, as
// Kubernetes' 0644 without defaultMode and a Compose file secret are. Neither message says anything of the content.
// The warning goes to logger, the default when nil. Windows reports no such bits. Each module that reads a secret
// file keeps this copy (go/docs/design.md).
func secretFileMode(logger *slog.Logger, path string, mode fs.FileMode) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	perm := mode.Perm()
	if perm&0o022 != 0 {
		return fmt.Errorf("%s: mode %#o lets group or others write the secret file (servers.md rule 27)", path, perm)
	}
	if perm&0o004 != 0 {
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("others can read a secret file (servers.md rule 27)", "file", path, "mode", fmt.Sprintf("%#o", perm))
	}
	return nil
}

// checkSecretPath is [secretFileMode] for the file at path.
func checkSecretPath(logger *slog.Logger, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return secretFileMode(logger, path, info.Mode())
}
