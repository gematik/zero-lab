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
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Rule 24 of docs/design/servers.md: a timeout on every phase of an outbound call. Making the connection to an
// Aktensystem is a phase of its own, bounded by connect_timeout, while timeout keeps bounding the answer.

func TestRule24ConnectTimeoutEndsAConnectionThatIsNotMade(t *testing.T) {
	// A dial that hangs until its context ends, as one to an address whose packets are dropped.
	hanging := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	client, err := NewClient(EnvRef, ProviderNumber1, nil,
		WithHTTPClient(&http.Client{Transport: hanging}), WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}),
		WithTimeout(10*time.Second), WithConnectTimeout(50*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	resp, err := client.HTTPClient.Get("https://aktensystem.invalid/")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("a connection that was never made answered")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("gave up after %v, not after the connect timeout", elapsed)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want the dial's deadline", err)
	}
}

func TestRule24ConnectTimeoutLeavesTheAnswerToTimeout(t *testing.T) {
	const answerAfter = 300 * time.Millisecond
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(answerAfter)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	client, err := NewClient(EnvRef, ProviderNumber1, nil,
		WithTLSConfig(srv.Client().Transport.(*http.Transport).TLSClientConfig),
		WithTimeout(10*time.Second), WithConnectTimeout(50*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}

	resp, err := client.HTTPClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("an answer later than the connect timeout was cut off: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d", resp.StatusCode)
	}
}
