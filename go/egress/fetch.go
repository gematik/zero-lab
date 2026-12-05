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

package egress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// Fetcher is what a check asks of the network: an OCSP responder or a CRL host. The host performs it with
// its own client, proxy and timeouts; the checks open no connection themselves. An error is "did not
// answer", which the checks treat as no source, as they do a nil Fetcher.
type Fetcher interface {
	// OCSP POSTs the DER request to the responder at url and returns its DER response.
	OCSP(ctx context.Context, url string, request []byte) ([]byte, error)
	// CRL GETs the DER CRL at url.
	CRL(ctx context.Context, url string) ([]byte, error)
}

// The body limits of the fetches: an OCSP response is a few kilobytes even with a delegate's certificate,
// while a public CA's CRL can run to megabytes.
const (
	maxOCSPBytes = 64 << 10
	maxCRLBytes  = 16 << 20
)

type httpFetcher struct {
	client          *http.Client
	maxOCSP, maxCRL int64
}

// NewHTTPFetcher is a [Fetcher] over the host's client; a nil client fails every fetch, as no default client
// is used. OCSP and CRLs are published over plain HTTP and prove themselves by their signatures, so its
// requests are marked [SelfVerifying] and the egress client of [NewClient] lets them through. Only http and
// https URLs are fetched, no redirect is followed, and an answer is read up to 64 KiB (OCSP) or 16 MiB (CRL).
func NewHTTPFetcher(client *http.Client) Fetcher {
	return &httpFetcher{client: client, maxOCSP: maxOCSPBytes, maxCRL: maxCRLBytes}
}

func (f *httpFetcher) OCSP(ctx context.Context, url string, request []byte) ([]byte, error) {
	return f.fetch(ctx, http.MethodPost, url, request, f.maxOCSP)
}

func (f *httpFetcher) CRL(ctx context.Context, url string) ([]byte, error) {
	return f.fetch(ctx, http.MethodGet, url, nil, f.maxCRL)
}

func (f *httpFetcher) fetch(ctx context.Context, method, target string, body []byte, limit int64) ([]byte, error) {
	if f.client == nil {
		return nil, errors.New("egress: no HTTP client")
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("egress: %q: %w", target, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("egress: %q: only http and https are fetched", target)
	}
	request, err := http.NewRequestWithContext(SelfVerifying(ctx), method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/ocsp-request")
		request.Header.Set("Accept", "application/ocsp-response")
	}
	// No redirect is followed, whatever the host's client would do (servers.md rules 2 and 30): the fetches
	// are plain http, so whoever is on the path could send them on to loopback or a private range. A 3xx is
	// an answer other than 200 and gives no status.
	client := *f.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("egress: %s answered %d", request.URL, response.StatusCode)
	}
	answer, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(answer)) > limit {
		return nil, fmt.Errorf("egress: %s answered more than %d bytes", request.URL, limit)
	}
	return answer, nil
}
