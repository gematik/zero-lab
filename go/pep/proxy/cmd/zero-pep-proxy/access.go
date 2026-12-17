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

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/gematik/zero-lab/go/pep/proxy"
)

const (
	accessPathEnv      = "PEP_ACCESS_PATH"
	identityHeadersEnv = "PEP_IDENTITY_HEADERS"
)

// retiredVariables went with the PDP backend and the tokens it handed to an application. Each stops the start: a
// deployment that still sets one counts on what is gone.
var retiredVariables = []string{
	"PEP_BACKEND", "PEP_AS_ISSUER", "PEP_CLIENT_ID", "PEP_CLIENT_SIGNING_KEY_PATH", "PEP_REDIRECT_URI", "PEP_SCOPES",
	"PEP_API_UPSTREAM",
}

func refuseRetired(getenv func(string) string) error {
	for _, name := range retiredVariables {
		if getenv(name) != "" {
			return fmt.Errorf("%s went with the PDP backend: zero-pep-proxy logs users in and hands no tokens to an application any more; unset it", name)
		}
	}
	return nil
}

// loadAccess reads the access rules. Without them nobody could enter, or everybody who has an account at a provider,
// so the start stops.
func loadAccess(path string) (proxy.Access, error) {
	var file struct {
		Access proxy.Access `yaml:"access"`
	}
	err := loadYAML(path, &file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s: %q does not exist; it says who may enter, see access.example.yaml", accessPathEnv, path)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", accessPathEnv, err)
	}
	if err := file.Access.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %q: %w", accessPathEnv, path, err)
	}
	return file.Access, nil
}

// identityHeaders reads the comma-separated names of the extra identity headers.
func identityHeaders(value string) ([]proxy.ExtraHeader, error) {
	if value == "" {
		return nil, nil
	}
	var extra []proxy.ExtraHeader
	for name := range strings.SplitSeq(value, ",") {
		extra = append(extra, proxy.ExtraHeader(strings.TrimSpace(name)))
	}
	if err := proxy.CheckExtraHeaders(extra); err != nil {
		return nil, fmt.Errorf("%s: %w", identityHeadersEnv, err)
	}
	return extra, nil
}
