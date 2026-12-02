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
	"fmt"
	"log/slog"
	"time"
)

// MaxRevocationTimeout is the longest share a host may give one revocation source: a responder that has not
// answered by then is not going to, and every handshake to its servers waits that long (servers.md rule 24).
const MaxRevocationTimeout = 30 * time.Second

// RevocationTimeoutsFromHost reads [Options.OCSPTimeout] and [Options.CRLTimeout] from the variables ocspName and
// crlName through getenv, the host's (os.Getenv, or its own configuration's lookup): Go durations such as "3s",
// unset for the default. A value that does not parse, is not positive or exceeds [MaxRevocationTimeout] is
// refused, its message naming the variable.
func RevocationTimeoutsFromHost(getenv func(string) string, ocspName, crlName string) (ocsp, crl time.Duration, err error) {
	if ocsp, err = revocationTimeout(getenv, ocspName); err != nil {
		return 0, 0, err
	}
	if crl, err = revocationTimeout(getenv, crlName); err != nil {
		return 0, 0, err
	}
	return ocsp, crl, nil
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
	if timeout <= 0 || timeout > MaxRevocationTimeout {
		return 0, fmt.Errorf("egress: %s: %v is not within (0, %v]", name, timeout, MaxRevocationTimeout)
	}
	return timeout, nil
}

// LogValue is what the host reports of the options at start (servers.md rule 7): the forward proxy without its
// credentials and the timeouts in effect.
func (o Options) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("proxy", o.Proxy.String()),
		slog.Duration("ocsp_timeout", o.ocspTimeout()),
		slog.Duration("crl_timeout", o.crlTimeout()),
	)
}

// LogVerdicts is an [Options.Observe] that writes to logger what the host must see (servers.md rule 14): a server
// accepted with warnings, [WarningRevocationUnavailable] among them, at Warn, and a refused one at Warn with its
// code; an accepted server without warnings at Debug. It logs the host name, the code, the warnings and the
// detail, which names rules and algorithms, never certificate contents.
func LogVerdicts(logger *slog.Logger) func(host string, verdict Verdict) {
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

// HostNames are the variables a host configures go/egress with, by the names its configuration gives them.
type HostNames struct {
	// ProxyCredentialsPath names the file with the forward proxy's user:password ([ProxyFromHost]).
	ProxyCredentialsPath string
	// OCSPTimeout and CRLTimeout hold the revocation sources' shares ([RevocationTimeoutsFromHost]).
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
// HTTP_PROXY and NO_PROXY with the credentials of the file names.ProxyCredentialsPath names, the revocation
// timeouts, and every verdict to logger ([LogVerdicts]). getenv and readFile are the host's, so this package reads
// nothing itself. The host reports the result at start: logger.Info("egress", "options", opts).
func OptionsFromHost(getenv func(string) string, readFile func(string) ([]byte, error), names HostNames, logger *slog.Logger) (Options, error) {
	proxy, err := ProxyFromHost(getenv, readFile, names.ProxyCredentialsPath)
	if err != nil {
		return Options{}, err
	}
	ocsp, crl, err := RevocationTimeoutsFromHost(getenv, names.OCSPTimeout, names.CRLTimeout)
	if err != nil {
		return Options{}, err
	}
	return Options{Proxy: proxy, OCSPTimeout: ocsp, CRLTimeout: crl, Observe: LogVerdicts(logger)}, nil
}
