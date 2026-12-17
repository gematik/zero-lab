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
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// marker stands for the authorization server's or a browser's input; an error or a log line that holds it carries
// that input out of the workload (servers.md rule 14).
const marker = "PEER-INPUT-7f3a"

// Server rule 14: an identity provider's error on the callback is logged as a registered code at most; the browser
// brings it, so an unregistered code and error_description stay out of the log.
func TestServerRule14_AnIdentityProvidersErrorIsNotLogged(t *testing.T) {
	var logs bytes.Buffer
	cfg := testConfig(&failingBackend{})
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sess := s.sessions.create()
	sess.State = "test-state"
	if err := s.sessions.save(t.Context(), sess); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/oauth2/callback?state=test-state&error="+marker+"&error_description="+marker, nil)
	req.AddCookie(&http.Cookie{Name: s.cookie.Name, Value: sess.token}) //nolint:gosec // request cookie in a test
	s.Handler().ServeHTTP(httptest.NewRecorder(), req)
	if !strings.Contains(logs.String(), `refused the login" idp_iss="" error="an unregistered error code"`) || strings.Contains(logs.String(), marker) {
		t.Errorf("log:\n%s", logs.String())
	}
}
