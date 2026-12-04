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

package otlp

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"time"
)

// The limits a Config leaves at zero take.
const (
	DefaultQueueSize = 2048
	DefaultBatchSize = 512
	DefaultInterval  = 5 * time.Second
	DefaultTimeout   = 10 * time.Second
	DefaultMaxSeries = 1000
)

// Service names the program in every export (the resource's service.name, service.version and
// service.instance.id).
type Service struct {
	Name     string
	Version  string
	Instance string
}

// Config is what [New] exports with. An empty URL means no telemetry.
type Config struct {
	// URL is the collector's base URL; the signals go to URL/v1/traces, /v1/logs and /v1/metrics. https:// is
	// verified by HTTPClient's TLS; http:// is allowed on a loopback address, inside the pod, and elsewhere only
	// with PlaintextAccepted (servers.md rule 29).
	URL string
	// PlaintextAccepted is the operator's acceptance of http:// outside the pod, which the deployment protects.
	PlaintextAccepted bool
	// HTTPClient carries the requests; the command builds it ([ConfigFromHost] does). Required with a URL.
	HTTPClient *http.Client
	Service    Service
	// Logger hears the exporter's own trouble: failed exports, an instrument asked for under another kind. Nil
	// is slog.Default.
	Logger *slog.Logger
	// QueueSize bounds each signal's queue, BatchSize a request's records, Interval the time a record waits and
	// the metrics' period, Timeout one request.
	QueueSize, BatchSize int
	Interval, Timeout    time.Duration
	// MaxSeries bounds the attribute sets of one instrument.
	MaxSeries int
}

// LogValue is what a host reports of the configuration at start (servers.md rule 7): the endpoint, its mode and
// the service, never credentials.
func (c Config) LogValue() slog.Value {
	if c.URL == "" {
		return slog.GroupValue(slog.String("endpoint", "none, no telemetry"))
	}
	mode := "tls"
	if u, err := url.Parse(c.URL); err == nil && u.Scheme == "http" {
		mode = "plaintext on loopback"
		if !loopback(u.Hostname()) {
			mode = "plaintext the operator accepts"
		}
	}
	return slog.GroupValue(
		slog.String("endpoint", c.URL),
		slog.String("mode", mode),
		slog.String("service", c.Service.Name),
	)
}

func (c Config) withDefaults() Config {
	if c.QueueSize == 0 {
		c.QueueSize = DefaultQueueSize
	}
	if c.BatchSize == 0 {
		c.BatchSize = DefaultBatchSize
	}
	if c.Interval == 0 {
		c.Interval = DefaultInterval
	}
	if c.Timeout == 0 {
		c.Timeout = DefaultTimeout
	}
	if c.MaxSeries == 0 {
		c.MaxSeries = DefaultMaxSeries
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return c
}

// validate holds the configuration to rule 29 and to its limits, returning the base URL without a trailing slash.
func (c Config) validate() (string, error) {
	u, err := url.Parse(c.URL)
	if err != nil {
		return "", fmt.Errorf("otlp: URL: %w", err)
	}
	switch {
	case u.Scheme != "https" && u.Scheme != "http":
		return "", fmt.Errorf("otlp: URL %q: the scheme is https or http", c.URL)
	case u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return "", fmt.Errorf("otlp: URL %q: a host and a path only, no credentials, query or fragment", c.URL)
	case u.Scheme == "http" && !loopback(u.Hostname()) && !c.PlaintextAccepted:
		return "", fmt.Errorf("otlp: URL %q: plaintext outside the pod needs the operator's acceptance (servers.md rule 29)", c.URL)
	case c.HTTPClient == nil:
		return "", errors.New("otlp: an HTTPClient, built by the command, is required with a URL")
	case c.Service.Name == "":
		return "", errors.New("otlp: the service's name is required")
	case c.QueueSize < 1 || c.BatchSize < 1 || c.Interval <= 0 || c.Timeout <= 0 || c.MaxSeries < 1:
		return "", errors.New("otlp: queue, batch, interval, timeout and series limits are positive")
	}
	if t, ok := c.HTTPClient.Transport.(*http.Transport); ok && t.TLSClientConfig != nil && t.TLSClientConfig.InsecureSkipVerify {
		return "", errors.New("otlp: a client that skips verification is refused")
	}
	base := u.String()
	for len(base) > 0 && base[len(base)-1] == '/' {
		base = base[:len(base)-1]
	}
	return base, nil
}

// loopback says whether host is a loopback address, which only the pod's own containers reach; a name, even
// localhost, is not.
func loopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// HostNames are the variables a host configures the exporter with.
type HostNames struct {
	URL, PlaintextAccepted, TLSCAPath, TLSCertPath, TLSKeyPath string
}

// HostVariables are the variables of a host whose variables start with prefix, such as "AUTHSERVER":
// AUTHSERVER_OTLP_URL, AUTHSERVER_OTLP_PLAINTEXT_ACCEPTED, AUTHSERVER_OTLP_TLS_CA_PATH and, for mTLS,
// AUTHSERVER_OTLP_TLS_CERT_PATH and AUTHSERVER_OTLP_TLS_KEY_PATH.
func HostVariables(prefix string) HostNames {
	return HostNames{
		URL:               prefix + "_OTLP_URL",
		PlaintextAccepted: prefix + "_OTLP_PLAINTEXT_ACCEPTED",
		TLSCAPath:         prefix + "_OTLP_TLS_CA_PATH",
		TLSCertPath:       prefix + "_OTLP_TLS_CERT_PATH",
		TLSKeyPath:        prefix + "_OTLP_TLS_KEY_PATH",
	}
}

// Host is how [ConfigFromHost] reaches the host's configuration; this package reads nothing itself.
type Host struct {
	Getenv   func(string) string
	ReadFile func(string) ([]byte, error)
	Stat     func(string) (fs.FileInfo, error)
	Logger   *slog.Logger
}

// ConfigFromHost is the Config a server builds from its configuration, checked as [New] checks it: the URL (unset,
// no telemetry), the acceptance of plaintext (exactly "true"; any other value is none), and for https:// a client
// verifying the collector under the CA bundle of the CA path, or the system's roots without one, presenting the
// certificate and key of the two key paths if both are set. The key file is checked by servers.md rule 27. The
// client takes no proxy: the collector is inside the cluster.
func ConfigFromHost(host Host, names HostNames, service Service) (Config, error) {
	cfg := Config{
		URL:               host.Getenv(names.URL),
		PlaintextAccepted: host.Getenv(names.PlaintextAccepted) == "true",
		Service:           service,
		Logger:            host.Logger,
	}
	if cfg.URL == "" {
		return cfg, nil
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if path := host.Getenv(names.TLSCAPath); path != "" {
		pem, err := host.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("otlp: %s: %w", names.TLSCAPath, err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return Config{}, fmt.Errorf("otlp: %s: %s holds no PEM certificate", names.TLSCAPath, path)
		}
		tlsConfig.RootCAs = roots
	}
	certPath, keyPath := host.Getenv(names.TLSCertPath), host.Getenv(names.TLSKeyPath)
	switch {
	case certPath != "" && keyPath != "":
		info, err := host.Stat(keyPath)
		if err != nil {
			return Config{}, fmt.Errorf("otlp: %s: %w", names.TLSKeyPath, err)
		}
		if err := secretFileMode(host.Logger, keyPath, info.Mode()); err != nil {
			return Config{}, fmt.Errorf("otlp: %s: %w", names.TLSKeyPath, err)
		}
		certPEM, err := host.ReadFile(certPath)
		if err != nil {
			return Config{}, fmt.Errorf("otlp: %s: %w", names.TLSCertPath, err)
		}
		keyPEM, err := host.ReadFile(keyPath)
		if err != nil {
			return Config{}, fmt.Errorf("otlp: %s: %w", names.TLSKeyPath, err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return Config{}, fmt.Errorf("otlp: %s and %s do not make a certificate with its key", names.TLSCertPath, names.TLSKeyPath)
		}
		tlsConfig.Certificates = []tls.Certificate{pair}
	case certPath != "" || keyPath != "":
		return Config{}, fmt.Errorf("otlp: %s and %s are set together or not at all", names.TLSCertPath, names.TLSKeyPath)
	}
	cfg.HTTPClient = &http.Client{Transport: &http.Transport{
		TLSClientConfig:       tlsConfig,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: DefaultTimeout,
	}}
	if _, err := cfg.withDefaults().validate(); err != nil {
		return Config{}, fmt.Errorf("%w (%s)", err, names.URL)
	}
	return cfg, nil
}

// secretFileMode is the start check of servers.md rule 27 for a secret file: one that group or others can write is
// refused, as someone other than the platform could have replaced it; one that others can read is a warning, as
// Kubernetes' 0644 without defaultMode and a Compose file secret are. Neither message says anything of the content.
// Windows reports no such bits. Each module that reads a secret file keeps this copy (go/docs/design.md).
func secretFileMode(logger *slog.Logger, path string, mode fs.FileMode) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	perm := mode.Perm()
	if perm&0o022 != 0 {
		return fmt.Errorf("%s: mode %#o lets group or others write the secret file (servers.md rule 27)", path, perm)
	}
	if perm&0o004 != 0 {
		if logger == nil {
			logger = slog.Default()
		}
		logger.Warn("others can read a secret file (servers.md rule 27)", "file", path, "mode", fmt.Sprintf("%#o", perm))
	}
	return nil
}
