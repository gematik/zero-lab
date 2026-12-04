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
	"runtime/debug"
	"strings"
)

// Version is the zero-epa release version. It defaults to "dev" and is overridden
// at build time via -ldflags "-X github.com/gematik/zero-lab/go/epa.Version=<v>".
// It ends up in the x-useragent header as [headerVersion] makes it fit.
var Version = "dev"

// clientID is the x-useragent's first part: up to 20 characters of [a-zA-Z0-9-] (A_22470-06).
const clientID = "zero-epa-client"

// maxHeaderVersion is the length A_22470-06 allows the x-useragent's version.
const maxHeaderVersion = 15

// headerVersion is version as A_22470-06 allows it in x-useragent: up to 15 characters of [a-zA-Z0-9.-]. Another
// character becomes "-"; a longer version is cut at the last "." or "-" that keeps it within 15 characters, so a
// pre-release such as 0.29.1-dev.81e086a is sent as 0.29.1-dev, and one without such a place is cut at 15.
// Every Aktensystem refuses the VAU handshake of a client whose x-useragent breaks the format.
func headerVersion(version string) string {
	fitted := []byte(version)
	for i, c := range fitted {
		allowed := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-'
		if !allowed {
			fitted[i] = '-'
		}
	}
	if len(fitted) <= maxHeaderVersion {
		if len(fitted) == 0 {
			return "dev"
		}
		return string(fitted)
	}
	for i := maxHeaderVersion; i > 0; i-- {
		if fitted[i] == '.' || fitted[i] == '-' {
			return string(fitted[:i])
		}
	}
	return string(fitted[:maxHeaderVersion])
}

// ResolveVersion returns the ldflags-injected Version when set, otherwise the module
// version embedded by `go install …@vX.Y.Z` (read from the build info).
func ResolveVersion() string {
	if Version != "dev" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v := bi.Main.Version; v != "" && v != "(devel)" {
			return strings.TrimPrefix(v, "v")
		}
	}
	return Version
}
