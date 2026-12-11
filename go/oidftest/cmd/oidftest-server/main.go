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

// Command oidftest-server serves the test federation of package oidftest, a federation master and one sektoral IDP,
// outside a test: as a pod that relying parties in a cluster reach through their egress client, for end-to-end
// tests of a real login. It is TEST-ONLY: every key but a given one is generated at start and lives as long as the
// process, the IDP logs in a fixed test user at once, and nothing of it belongs in a production deployment.
//
// It listens with TLS on OIDFTEST_LISTEN_URL and is reached under OIDFTEST_PUBLIC_URL, a DNS name, below which are
// every entity identifier and endpoint (the master at the root, the IDP at /idp). Its server certificate is the
// deployment's (OIDFTEST_LISTEN_TLS_CERT_PATH, _KEY_PATH), or issued for the public host by a CA, given
// (OIDFTEST_CA_CERT_PATH, _KEY_PATH) or generated at start and written to OIDFTEST_CA_OUT_PATH. The master's key
// is given (OIDFTEST_MASTER_KEY_PATH) or generated, and its public key written as a JWKS to
// OIDFTEST_TRUST_ANCHOR_OUT_PATH, the trust anchor of the relying parties. The relying parties of
// OIDFTEST_RELYING_PARTIES are onboarded the first time they are asked about, their entity configurations fetched
// over TLS verified against OIDFTEST_RELYING_PARTY_TLS_CA_PATH or the system's roots.
package main

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gematik/zero-lab/go/oidftest"
)

// version is set by the image build.
var version = "dev"

const shutdownTimeout = 10 * time.Second

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	err := run(ctx, os.Getenv, os.ReadFile, logger)
	stop()
	if err != nil {
		logger.Error("oidftest-server stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(ctx context.Context, getenv func(string) string, readFile func(string) ([]byte, error), logger *slog.Logger) error {
	c, err := configFromEnv(getenv, readFile, time.Now())
	if err != nil {
		return fmt.Errorf("the configuration is refused: %w", err)
	}
	s, err := newServer(c, logger, time.Now)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", c.listen)
	if err != nil {
		return err
	}
	return s.serve(ctx, listener)
}

// server is the federation behind its TLS listener.
type server struct {
	http       *http.Server
	federation *oidftest.Federation
	logger     *slog.Logger
	started    []any
	ip         bool
}

// newServer makes the federation of c and writes what the relying parties take from it: the CA and the trust
// anchor.
func newServer(c *config, logger *slog.Logger, now func() time.Time) (*server, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequestClientCert}
	started := []any{"version", version, "public_url", c.publicURL, "listen", "https://" + c.listen, "test_only", true}
	switch {
	case c.certificate != nil:
		certificate := c.certificate
		tlsConfig.Certificates = []tls.Certificate{*certificate}
		started = append(started, "server_certificate", "given", "server_certificate_not_after", certificate.Leaf.NotAfter)
	default:
		i, err := newIssuer(c.authority, c.host, now)
		if err != nil {
			return nil, err
		}
		tlsConfig.GetCertificate = i.getCertificate
		source := "given"
		if c.generatedCA {
			source = "generated"
		}
		sum := sha256.Sum256(c.authority.cert.Raw)
		started = append(started, "server_certificate", "issued", "ca", source, "ca_sha256", hex.EncodeToString(sum[:]))
		if c.caOut != "" {
			if err := os.WriteFile(c.caOut, c.authority.pem(), 0o644); err != nil { //nolint:gosec // G306: a CA certificate, no secret
				return nil, fmt.Errorf("%s: %w", caOutPathEnv, err)
			}
			started = append(started, "ca_written_to", c.caOut)
		}
	}

	opts := []oidftest.Option{}
	if len(c.relyingParties) > 0 {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.relyingPartyRoots}
		opts = append(opts, oidftest.WithOnDemandOnboarding(&http.Client{Transport: transport, Timeout: 30 * time.Second}, c.relyingParties...))
	}
	federation, err := oidftest.Standalone(oidftest.StandaloneConfig{PublicURL: c.publicURL, MasterKey: c.masterKey, Logger: logger}, opts...)
	if err != nil {
		return nil, err
	}
	anchor := federation.TrustAnchor()
	thumbprint, err := anchor.Keys[0].Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, err
	}
	masterSource := "given"
	if c.masterKey == nil {
		masterSource = "generated"
	}
	started = append(started, "master_key", masterSource, "master_key_thumbprint", hex.EncodeToString(thumbprint),
		"idp", federation.IDP().Issuer(), "relying_parties", c.relyingParties)
	if c.trustAnchorOut != "" {
		data, err := json.Marshal(anchor)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(c.trustAnchorOut, data, 0o644); err != nil { //nolint:gosec // G306: a public key, read by the relying parties' pods
			return nil, fmt.Errorf("%s: %w", trustAnchorOutEnv, err)
		}
		started = append(started, "trust_anchor_written_to", c.trustAnchorOut)
	}
	return &server{
		http: &http.Server{
			Handler:           federation.Handler(),
			TLSConfig:         tlsConfig,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    32 << 10,
			ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
		},
		federation: federation,
		logger:     logger,
		started:    started,
		ip:         c.ip != nil,
	}, nil
}

// serve serves on listener until ctx ends, then lets the requests in flight finish.
func (s *server) serve(ctx context.Context, listener net.Listener) error {
	s.logger.Info("oidftest-server started: TEST-ONLY, never part of a production deployment", s.started...)
	if s.ip {
		s.logger.Warn("the public URL names an IP address: a relying party whose client verifies under go/egress's web profile cannot reach it (TLSV-024); give a host name for one", "public_url", s.federation.MasterURL())
	}
	served := make(chan error, 1)
	go func() { served <- s.http.ServeTLS(listener, "", "") }()
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	err := s.http.Shutdown(shutdown)
	if served := <-served; served != nil && !errors.Is(served, http.ErrServerClosed) {
		return served
	}
	s.logger.Info("oidftest-server stopped")
	return err
}
