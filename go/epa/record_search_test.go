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
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// searchProxy is a proxy whose providers answer the information service from aktensystem, provider n under
// /n/, except a hanging provider, whose login waits until the test ends, as one that cannot be reached.
func searchProxy(t *testing.T, aktensystem *httptest.Server, hanging ProviderNumber) *Proxy {
	t.Helper()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	return &Proxy{
		records: map[string]PatientRecordMetadata{},
		sessionManager: &sessionManager{
			sessions: map[ProviderNumber]*Session{},
			login: func(provider ProviderNumber) (*Session, error) {
				if provider == hanging {
					<-release
					return nil, errors.New("not reached")
				}
				base := fmt.Sprintf("%s/%d", aktensystem.URL, provider)
				return &Session{Client: &Client{ProviderNumber: provider, BaseURL: base, HTTPClient: aktensystem.Client()}}, nil
			},
		},
	}
}

// recordAtProvider1 has the record at provider 1, with its consent decisions, and at no other provider.
func recordAtProvider1() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/1/information/api/v1/ehr":
			w.WriteHeader(http.StatusNoContent)
		case "/1/information/api/v1/ehr/consentdecisions":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"functionId":"medication","decision":"permit"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestTask471ARecordSearchAnswersOnceOneProviderHasTheRecord(t *testing.T) {
	aktensystem := recordAtProvider1()
	defer aktensystem.Close()
	p := searchProxy(t, aktensystem, ProviderNumber3)

	done := make(chan *Session, 1)
	go func() {
		session, _ := p.findRecordProvider("X123456789")
		done <- session
	}()
	select {
	case session := <-done:
		if session == nil || session.ProviderNumber != ProviderNumber1 {
			t.Fatalf("session = %v, want provider 1's", session)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the search waited for a provider after the record was found")
	}
}

func TestTask471InsurantInfoListsAProviderItDidNotWaitForAsSkipped(t *testing.T) {
	aktensystem := recordAtProvider1()
	defer aktensystem.Close()
	p := searchProxy(t, aktensystem, ProviderNumber3)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /insurants/{insurantID}", p.HandleInsurantInfo)

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/insurants/X123456789", nil))
		done <- rec
	}()
	var rec *httptest.ResponseRecorder
	select {
	case rec = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the insurant info waited for a provider after the record was found")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	var info InsurantInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if !info.Record.Found || info.Record.Provider != ProviderNumber1 {
		t.Errorf("record = %+v, want found at provider 1", info.Record)
	}
	if len(info.Providers) != len(AllProviders) {
		t.Fatalf("providers = %+v, want one per provider", info.Providers)
	}
	for _, s := range info.Providers {
		switch s.Number {
		case ProviderNumber1:
			if !s.RecordFound || len(s.ConsentDecisions) != 1 || s.Skipped {
				t.Errorf("provider 1 = %+v", s)
			}
		case ProviderNumber3:
			if !s.Skipped || s.Error != "" || s.RecordFound {
				t.Errorf("provider 3 = %+v, want skipped without an error", s)
			}
		}
	}
	if !strings.Contains(rec.Body.String(), `"skipped":true`) {
		t.Errorf("the answer does not mark the skipped provider: %s", rec.Body)
	}
}

func TestTask471ARecordSearchWithoutTheRecordWaitsForEveryProvider(t *testing.T) {
	const late = 200 * time.Millisecond
	aktensystem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/3/") {
			time.Sleep(late)
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer aktensystem.Close()
	p := searchProxy(t, aktensystem, 0)

	start := time.Now()
	_, err := p.findRecordProvider("X123456789")
	if err == nil {
		t.Fatal("a record was found")
	}
	if time.Since(start) < late {
		t.Error("not found was reported before the last provider answered")
	}
	if len(err.Errors) != len(AllProviders) {
		t.Errorf("errors = %+v, want one per provider", err.Errors)
	}
}
