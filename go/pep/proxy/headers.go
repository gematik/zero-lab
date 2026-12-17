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

package proxy

import (
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// The identity headers an application reads. The first four are oauth2-proxy's.
const (
	headerUser              = "X-Auth-Request-User"
	headerEmail             = "X-Auth-Request-Email"
	headerGroups            = "X-Auth-Request-Groups"
	headerPreferredUsername = "X-Auth-Request-Preferred-Username"
	headerProfession        = "X-Auth-Request-Profession"
	headerOrganization      = "X-Auth-Request-Organization"
	headerTIID              = "X-Auth-Request-TI-ID"
	headerIdentity          = "X-Auth-Request-Identity"
)

var identityHeaders = []string{
	headerUser, headerEmail, headerGroups, headerPreferredUsername, headerProfession, headerOrganization, headerTIID,
	headerIdentity,
}

// ExtraHeader names an identity header an application gets only when it is asked for, since it may carry the KVNR of
// an insured person (servers.md rule 20).
type ExtraHeader string

// The extra headers.
const (
	// ExtraTIID is X-Auth-Request-TI-ID, the Telematik-ID or the KVNR.
	ExtraTIID ExtraHeader = "ti_id"
	// ExtraIdentity is X-Auth-Request-Identity, every claim of the ID token as base64url of a JSON object.
	ExtraIdentity ExtraHeader = "identity"
)

// CheckExtraHeaders returns an error unless each of extra is one of the extra headers.
func CheckExtraHeaders(extra []ExtraHeader) error {
	for _, name := range extra {
		if name != ExtraTIID && name != ExtraIdentity {
			return fmt.Errorf("unknown identity header %q: %s or %s", name, ExtraTIID, ExtraIdentity)
		}
	}
	return nil
}

// removeIdentityHeaders drops what a client sent under the names an application trusts.
func removeIdentityHeaders(h http.Header) {
	for _, name := range identityHeaders {
		h.Del(name)
	}
}

// setIdentityHeaders replaces the identity headers of h by those of the claims of a login at a provider of kind.
func setIdentityHeaders(h http.Header, kind Kind, claims map[string]any, extra []ExtraHeader) error {
	removeIdentityHeaders(h)
	id := readIdentity(kind, claims)
	values := map[string]string{
		headerUser:              id.Subject,
		headerEmail:             id.Email,
		headerPreferredUsername: id.PreferredUsername,
		headerProfession:        id.Profession,
		headerOrganization:      id.Organization,
	}
	// The groups travel as a comma-separated list. One with a comma in its name would arrive as two, the second
	// perhaps one that the user is not in.
	values[headerGroups] = strings.Join(slices.DeleteFunc(slices.Clone(id.Groups), func(g string) bool {
		return strings.Contains(g, ",")
	}), ",")
	if slices.Contains(extra, ExtraTIID) {
		values[headerTIID] = id.TIID
	}
	if slices.Contains(extra, ExtraIdentity) {
		encoded, err := json.Marshal(claims, json.Deterministic(true))
		if err != nil {
			return errors.New("the claims of the session do not encode")
		}
		values[headerIdentity] = base64.RawURLEncoding.EncodeToString(encoded)
	}
	for name, value := range values {
		if value != "" && !hasControl(value) {
			h.Set(name, value)
		}
	}
	return nil
}

// hasControl reports whether s holds a control character, which no header value may (RFC 9110 Section 5.5).
func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}
