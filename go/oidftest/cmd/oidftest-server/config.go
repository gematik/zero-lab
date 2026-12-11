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
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// The variables of oidftest-server (naming-and-config.md).
const (
	listenURLEnv       = "OIDFTEST_LISTEN_URL"
	listenCertPathEnv  = "OIDFTEST_LISTEN_TLS_CERT_PATH"
	listenKeyPathEnv   = "OIDFTEST_LISTEN_TLS_KEY_PATH"
	publicURLEnv       = "OIDFTEST_PUBLIC_URL"
	caCertPathEnv      = "OIDFTEST_CA_CERT_PATH"
	caKeyPathEnv       = "OIDFTEST_CA_KEY_PATH"
	caOutPathEnv       = "OIDFTEST_CA_OUT_PATH"
	masterKeyPathEnv   = "OIDFTEST_MASTER_KEY_PATH"
	trustAnchorOutEnv  = "OIDFTEST_TRUST_ANCHOR_OUT_PATH"
	relyingPartiesEnv  = "OIDFTEST_RELYING_PARTIES"
	relyingPartyCAEnv  = "OIDFTEST_RELYING_PARTY_TLS_CA_PATH"
	maxRelyingParties  = 64
	listenURLExample   = "https://0.0.0.0:8443"
	publicURLExample   = "https://oidftest.example.svc:8443, the address relying parties reach this server under"
	relyingPartyFormat = "a comma-separated list of https entity identifiers"
)

// config is what oidftest-server reads from its environment.
type config struct {
	listen    string
	publicURL string
	host      string
	// Exactly one of certificate and authority is set: a server certificate the deployment issued, or the CA,
	// given or generated now, that issues one for host.
	certificate *tls.Certificate
	authority   *authority
	generatedCA bool
	caOut       string
	// masterKey is nil when a key is generated at start.
	masterKey      crypto.Signer
	trustAnchorOut string
	relyingParties []string
	// relyingPartyRoots verify the relying parties' servers when their entity configurations are fetched; nil is
	// the system's roots.
	relyingPartyRoots *x509.CertPool
}

// configFromEnv reads the configuration. What servers.md rule 17 refuses stops the start: a listener that is not
// https, a public URL that is no https URL of a DNS name, a certificate without its key or not for the public host
// or not valid now, a given certificate beside a CA, a CA without its key, a generated CA or master key that is
// written nowhere, and an empty CA bundle.
func configFromEnv(getenv func(string) string, readFile func(string) ([]byte, error), now time.Time) (*config, error) {
	c := &config{}
	listen, err := url.Parse(getenv(listenURLEnv))
	switch {
	case getenv(listenURLEnv) == "":
		return nil, fmt.Errorf("%s is not set: %s", listenURLEnv, listenURLExample)
	case err != nil || listen.Scheme != "https" || listen.Port() == "" || listen.User != nil ||
		(listen.Path != "" && listen.Path != "/") || listen.RawQuery != "" || listen.Fragment != "":
		return nil, fmt.Errorf("%s is https with an address and a port, %s: the IDP's PAR and token endpoints need mutual TLS", listenURLEnv, listenURLExample)
	}
	c.listen = listen.Host

	public, err := url.Parse(getenv(publicURLEnv))
	switch {
	case getenv(publicURLEnv) == "":
		return nil, fmt.Errorf("%s is not set: %s", publicURLEnv, publicURLExample)
	case err != nil || public.Scheme != "https" || public.Hostname() == "" || public.User != nil ||
		public.Path != "" || public.RawQuery != "" || public.Fragment != "":
		return nil, fmt.Errorf("%s is https with a host and no path: %s", publicURLEnv, publicURLExample)
	case net.ParseIP(public.Hostname()) != nil:
		return nil, fmt.Errorf("%s names an IP address: a client under the web profile has no host name to verify (TLSV-024); %s", publicURLEnv, publicURLExample)
	}
	c.publicURL = public.String()
	c.host = public.Hostname()

	if err := c.readTLS(getenv, readFile, now); err != nil {
		return nil, err
	}
	if err := c.readMaster(getenv, readFile); err != nil {
		return nil, err
	}
	return c, c.readRelyingParties(getenv, readFile)
}

func (c *config) readTLS(getenv func(string) string, readFile func(string) ([]byte, error), now time.Time) error {
	certPath, keyPath := getenv(listenCertPathEnv), getenv(listenKeyPathEnv)
	caCertPath, caKeyPath := getenv(caCertPathEnv), getenv(caKeyPathEnv)
	c.caOut = getenv(caOutPathEnv)
	switch {
	case (certPath == "") != (keyPath == ""):
		return fmt.Errorf("%s and %s are set together or not at all", listenCertPathEnv, listenKeyPathEnv)
	case (caCertPath == "") != (caKeyPath == ""):
		return fmt.Errorf("%s and %s are set together or not at all", caCertPathEnv, caKeyPathEnv)
	case certPath != "" && (caCertPath != "" || c.caOut != ""):
		return fmt.Errorf("%s is a server certificate the deployment issued: %s, %s and %s do not apply beside it", listenCertPathEnv, caCertPathEnv, caKeyPathEnv, caOutPathEnv)
	}
	if certPath != "" {
		chain, err := readFile(certPath)
		if err != nil {
			return fmt.Errorf("%s: %w", listenCertPathEnv, err)
		}
		key, err := readFile(keyPath)
		if err != nil {
			return fmt.Errorf("%s: %w", listenKeyPathEnv, err)
		}
		cert, err := tls.X509KeyPair(chain, key)
		if err != nil {
			return fmt.Errorf("%s and %s: %w", listenCertPathEnv, listenKeyPathEnv, err)
		}
		switch {
		case now.Before(cert.Leaf.NotBefore) || now.After(cert.Leaf.NotAfter):
			return fmt.Errorf("%s is not valid now: %s to %s", listenCertPathEnv, cert.Leaf.NotBefore.Format(time.RFC3339), cert.Leaf.NotAfter.Format(time.RFC3339))
		case cert.Leaf.VerifyHostname(c.host) != nil || len(cert.Leaf.DNSNames) == 0:
			return fmt.Errorf("%s does not name %s as a DNS name (TLSV-043)", listenCertPathEnv, c.host)
		}
		c.certificate = &cert
		return nil
	}
	if caCertPath == "" {
		a, err := newAuthority(now)
		if err != nil {
			return fmt.Errorf("generating the CA: %w", err)
		}
		if c.caOut == "" {
			return fmt.Errorf("%s is not set: the CA generated now has to be written where the relying parties take it from, or give one with %s and %s", caOutPathEnv, caCertPathEnv, caKeyPathEnv)
		}
		c.authority, c.generatedCA = a, true
		return nil
	}
	data, err := readFile(caCertPath)
	if err != nil {
		return fmt.Errorf("%s: %w", caCertPathEnv, err)
	}
	certs, err := parseCertificates(data)
	if err != nil {
		return fmt.Errorf("%s: %w", caCertPathEnv, err)
	}
	keyData, err := readFile(caKeyPath)
	if err != nil {
		return fmt.Errorf("%s: %w", caKeyPathEnv, err)
	}
	key, err := parseKey(keyData)
	if err != nil {
		return fmt.Errorf("%s: %w", caKeyPathEnv, err)
	}
	ca := certs[0]
	switch {
	case !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0:
		return fmt.Errorf("%s is not a CA that signs certificates", caCertPathEnv)
	case now.Before(ca.NotBefore) || now.After(ca.NotAfter):
		return fmt.Errorf("%s is not valid now", caCertPathEnv)
	case !publicKeysEqual(ca.PublicKey, key.Public()):
		return fmt.Errorf("%s is not the key of %s", caKeyPathEnv, caCertPathEnv)
	}
	c.authority = &authority{cert: ca, key: key}
	return nil
}

func (c *config) readMaster(getenv func(string) string, readFile func(string) ([]byte, error)) error {
	c.trustAnchorOut = getenv(trustAnchorOutEnv)
	path := getenv(masterKeyPathEnv)
	if path == "" {
		if c.trustAnchorOut == "" {
			return fmt.Errorf("%s is not set: the master key generated now has to be written where the relying parties take their trust anchor from, or give one with %s", trustAnchorOutEnv, masterKeyPathEnv)
		}
		return nil
	}
	data, err := readFile(path)
	if err != nil {
		return fmt.Errorf("%s: %w", masterKeyPathEnv, err)
	}
	key, err := parseKey(data)
	if err != nil {
		return fmt.Errorf("%s: %w", masterKeyPathEnv, err)
	}
	if ec, ok := key.Public().(*ecdsa.PublicKey); !ok || ec.Curve != elliptic.P256() {
		return fmt.Errorf("%s is not a P-256 key: the master signs with ES256", masterKeyPathEnv)
	}
	c.masterKey = key
	return nil
}

func (c *config) readRelyingParties(getenv func(string) string, readFile func(string) ([]byte, error)) error {
	for entry := range strings.SplitSeq(getenv(relyingPartiesEnv), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		u, err := url.Parse(entry)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("%s: %q is not an https entity identifier; %s is %s", relyingPartiesEnv, entry, relyingPartiesEnv, relyingPartyFormat)
		}
		c.relyingParties = append(c.relyingParties, entry)
	}
	if len(c.relyingParties) > maxRelyingParties {
		return fmt.Errorf("%s names more than %d relying parties", relyingPartiesEnv, maxRelyingParties)
	}
	path := getenv(relyingPartyCAEnv)
	if path == "" {
		return nil
	}
	data, err := readFile(path)
	if err != nil {
		return fmt.Errorf("%s: %w", relyingPartyCAEnv, err)
	}
	certs, err := parseCertificates(data)
	if err != nil {
		return fmt.Errorf("%s: %w", relyingPartyCAEnv, err)
	}
	c.relyingPartyRoots = x509.NewCertPool()
	for _, cert := range certs {
		c.relyingPartyRoots.AddCert(cert)
	}
	return nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	ea, err := x509.MarshalPKIXPublicKey(a)
	if err != nil {
		return false
	}
	eb, err := x509.MarshalPKIXPublicKey(b)
	if err != nil {
		return false
	}
	return bytes.Equal(ea, eb)
}
