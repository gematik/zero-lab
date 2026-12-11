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

package oidftest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	// maxStatement bounds a relying party's entity configuration as fetched.
	maxStatement = 64 << 10
	fetchTimeout = 10 * time.Second
)

// onboarding is the relying parties a federation onboards when first asked about them, and the client it fetches
// their entity configurations with.
type onboarding struct {
	client    *http.Client
	entityIDs []string
}

// statement fetches the entity configuration of entityID (OpenID Federation 1.0 section 9), each time it is called.
func (o *onboarding) statement(entityID string) func() ([]byte, error) {
	location := strings.TrimSuffix(entityID, "/") + "/.well-known/openid-federation"
	return func() ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
		defer cancel()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil) //nolint:gosec // G704: location is an entity identifier the operator listed, not a request's
		if err != nil {
			return nil, err
		}
		request.Header.Set("Accept", "application/entity-statement+jwt")
		response, err := o.client.Do(request) //nolint:gosec // G704: only the operator's listed entity identifiers are fetched
		if err != nil {
			return nil, err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: status %d", location, response.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, maxStatement+1))
		if err != nil {
			return nil, err
		}
		if len(body) > maxStatement {
			return nil, fmt.Errorf("%s: over %d bytes", location, maxStatement)
		}
		return body, nil
	}
}
