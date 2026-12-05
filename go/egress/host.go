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
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// The revocation sources' shares of a handshake unless told otherwise. A browser that soft-fails, as the web
// profile does (TLSV-044), gives an OCSP responder a few seconds (Firefox 3 s since version 27); a CRL is a
// download of up to 16 MiB and gets more. Each source has its own share, so a silent responder leaves the CRL
// its time.
const (
	defaultOCSPTimeout = 3 * time.Second
	defaultCRLTimeout  = 5 * time.Second
)

// maxRevocationTimeout is the longest share a host may give one revocation source: a responder that has not
// answered by then is not going to, and every handshake to its servers waits that long (servers.md rule 24).
const maxRevocationTimeout = 30 * time.Second

// Options are what a verifier lets the host choose: the clock (TLSV-002), the time it spends on revocation
// and who hears of its verdicts. None of them skips a rule. The zero value is the defaults without a forward
// proxy; a server builds its own with [OptionsFromHost], the only source of a proxy.
type Options struct {
	// Now is the clock; nil means time.Now. The configurations hand it to crypto/tls as well.
	Now func() time.Time
	// OCSPTimeout bounds the OCSP fetches of one handshake, all of the end entity's responders together;
	// zero means 3 s.
	OCSPTimeout time.Duration
	// CRLTimeout bounds the CRL fetches of one handshake, after the OCSP fetches; zero means 5 s.
	// [NewTransport]'s TLS handshake timeout grows by both, so revocation never uses up the handshake's time.
	CRLTimeout time.Duration
	// Observe, when set, hears the host name and the verdict of every handshake the profile judges, refused
	// or accepted, a reused verdict included, so that the host logs and counts the warnings of an accepted
	// server (servers.md rule 14): [WarningRevocationUnavailable] is what a server gets whose revocation
	// sources an attacker blocks. A path or name crypto/tls refuses itself ends the handshake before, with
	// crypto/tls's error. It runs inside the handshake and must return quickly.
	Observe func(host string, verdict Verdict)

	proxy *proxy
}

func (o Options) now() time.Time {
	if o.Now == nil {
		return time.Now()
	}
	return o.Now()
}

func (o Options) ocspTimeout() time.Duration {
	if o.OCSPTimeout <= 0 {
		return defaultOCSPTimeout
	}
	return o.OCSPTimeout
}

func (o Options) crlTimeout() time.Duration {
	if o.CRLTimeout <= 0 {
		return defaultCRLTimeout
	}
	return o.CRLTimeout
}

// revocationBudget is the most the revocation fetches of one handshake take.
func (o Options) revocationBudget() time.Duration { return o.ocspTimeout() + o.crlTimeout() }

// LogValue is what the host reports of the options at start (servers.md rule 7): the forward proxy without its
// credentials and the timeouts in effect.
func (o Options) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("proxy", o.proxy.String()),
		slog.Duration("ocsp_timeout", o.ocspTimeout()),
		slog.Duration("crl_timeout", o.crlTimeout()),
	)
}

// HostNames are the variables a host configures go/egress with, by the names its configuration gives them.
type HostNames struct {
	// ProxyCredentialsPath names the file with the forward proxy's user:password on one line.
	ProxyCredentialsPath string
	// OCSPTimeout and CRLTimeout hold the revocation sources' shares: Go durations such as "3s" within
	// (0, 30 s], unset for the default.
	OCSPTimeout string
	CRLTimeout  string
}

// HostVariables are the environment variables of a host whose variables start with prefix, such as "PEP":
// PEP_EGRESS_PROXY_CREDENTIALS_PATH, PEP_EGRESS_OCSP_TIMEOUT and PEP_EGRESS_CRL_TIMEOUT.
func HostVariables(prefix string) HostNames {
	return HostNames{
		ProxyCredentialsPath: prefix + "_EGRESS_PROXY_CREDENTIALS_PATH",
		OCSPTimeout:          prefix + "_EGRESS_OCSP_TIMEOUT",
		CRLTimeout:           prefix + "_EGRESS_CRL_TIMEOUT",
	}
}

// OptionsFromHost is the Options a server builds from its configuration: the forward proxy of HTTPS_PROXY,
// HTTP_PROXY and NO_PROXY (each also in lower case, as net/http reads them) with the credentials of the file
// names.ProxyCredentialsPath names, the revocation timeouts, and every verdict to logger: a server accepted
// with warnings or refused at Warn, an accepted one at Debug (servers.md rule 14). getenv and readFile are the
// host's (os.Getenv, os.ReadFile), so this package reads nothing itself. A proxy URL with user information and
// credentials without a proxy are refused. The host reports the result at start: logger.Info("egress", "options", opts).
func OptionsFromHost(getenv func(string) string, readFile func(string) ([]byte, error), names HostNames, logger *slog.Logger) (Options, error) {
	if getenv == nil || readFile == nil || logger == nil {
		return Options{}, errors.New("egress: the host's environment, file reader and logger are all required")
	}
	proxy, err := proxyFromHost(getenv, readFile, names.ProxyCredentialsPath)
	if err != nil {
		return Options{}, err
	}
	ocsp, err := revocationTimeout(getenv, names.OCSPTimeout)
	if err != nil {
		return Options{}, err
	}
	crl, err := revocationTimeout(getenv, names.CRLTimeout)
	if err != nil {
		return Options{}, err
	}
	return Options{OCSPTimeout: ocsp, CRLTimeout: crl, Observe: logVerdicts(logger), proxy: proxy}, nil
}

func revocationTimeout(getenv func(string) string, name string) (time.Duration, error) {
	raw := getenv(name)
	if raw == "" {
		return 0, nil
	}
	timeout, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("egress: %s: %q is no duration such as 3s", name, raw)
	}
	if timeout <= 0 || timeout > maxRevocationTimeout {
		return 0, fmt.Errorf("egress: %s: %v is not within (0, %v]", name, timeout, maxRevocationTimeout)
	}
	return timeout, nil
}

// logVerdicts writes to logger what the host must see (servers.md rule 14): the host name, the code, the
// warnings and the detail, which names rules and algorithms, never certificate contents.
func logVerdicts(logger *slog.Logger) func(host string, verdict Verdict) {
	return func(host string, verdict Verdict) {
		level, message := slog.LevelDebug, "egress: server accepted"
		switch {
		case !verdict.Valid():
			level, message = slog.LevelWarn, "egress: server refused"
		case len(verdict.Warnings) > 0:
			level, message = slog.LevelWarn, "egress: server accepted with warnings"
		}
		logger.LogAttrs(context.Background(), level, message,
			slog.String("host", host),
			slog.String("code", string(verdict.Code)),
			slog.Any("warnings", verdict.Warnings),
			slog.String("detail", verdict.Detail))
	}
}
