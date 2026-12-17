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
	"fmt"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"

	yaml "go.yaml.in/yaml/v4"

	"github.com/gematik/zero-lab/go/httpguard"
)

// InjectMode selects what a protected route forwards upstream to identify/authorize the user.
type InjectMode string

// The inject modes: nothing, or the identity headers.
const (
	InjectNone     InjectMode = ""
	InjectIdentity InjectMode = "identity"
)

// injectDPoP is the mode that went with the PDP backend; a routes file that still has it is told so.
const injectDPoP InjectMode = "dpop"

// Gate selects how a route resolves the session: none (passthrough), snapshot (the encrypted cookie alone), or
// session (the stored session, which needs no snapshot key).
type Gate string

// The gates, as described on Gate.
const (
	GateNone     Gate = "none"
	GateSnapshot Gate = "snapshot"
	GateSession  Gate = "session"
)

// Route maps a path prefix to an upstream. Gate selects session resolution; Access names the lists of rules of
// which one has to admit the user, none standing for all; Inject selects what is forwarded, and Headers the extra
// identity headers the upstream gets; StripPrefix removes PathPrefix before proxying.
type Route struct {
	PathPrefix  string        `yaml:"path_prefix"`
	Upstream    string        `yaml:"upstream"`
	Gate        Gate          `yaml:"gate"`
	Access      []string      `yaml:"access"`
	Inject      InjectMode    `yaml:"inject"`
	Headers     []ExtraHeader `yaml:"headers"`
	StripPrefix bool          `yaml:"strip_prefix"`

	upstream *url.URL
	proxy    *httputil.ReverseProxy
}

// RouteSources names where the gateway routes come from; zero-pep-proxy fills it from PEP_ROUTES_PATH and
// PEP_WEBAPP_UPSTREAM.
type RouteSources struct {
	// RoutesPath is a YAML routes file; when set it is authoritative and WebappUpstream is ignored.
	RoutesPath string
	// WebappUpstream makes the / route: identity injected, snapshot gate.
	WebappUpstream string
}

// RoutesFromConfig returns the gateway routes of src. Empty = forward_auth-only (no gateway).
func RoutesFromConfig(src RouteSources) ([]Route, error) {
	if src.RoutesPath != "" {
		return loadRoutes(src.RoutesPath)
	}
	if src.WebappUpstream != "" {
		return []Route{{PathPrefix: "/", Upstream: src.WebappUpstream, Inject: InjectIdentity, Gate: GateSnapshot}}, nil
	}
	return nil, nil
}

type routesFile struct {
	Routes []Route `yaml:"routes"`
}

func loadRoutes(path string) ([]Route, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read routes %q: %w", path, err)
	}
	var f routesFile
	decoder := yaml.NewDecoder(bytes.NewReader(b))
	decoder.KnownFields(true)
	if err := decoder.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse routes %q: %w", path, err)
	}
	return f.Routes, nil
}

// validateRoutes defaults the gate from inject, checks the enums, rejects empty/duplicate prefixes, bad upstreams and
// an open route that asks for a user, and returns the routes sorted longest-prefix-first.
func validateRoutes(routes []Route) ([]Route, error) {
	seen := map[string]bool{}
	out := make([]Route, len(routes))
	copy(out, routes)
	for i := range out {
		rt := &out[i]
		if rt.PathPrefix == "" {
			return nil, fmt.Errorf("route %d: empty path_prefix", i)
		}
		if err := httpguard.CheckPath(rt.PathPrefix); err != nil {
			return nil, fmt.Errorf("route %d: path_prefix is not a canonical path", i)
		}
		if seen[rt.PathPrefix] {
			return nil, fmt.Errorf("duplicate route prefix %q", rt.PathPrefix)
		}
		seen[rt.PathPrefix] = true
		u, err := url.Parse(rt.Upstream)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("route %q: invalid upstream %q", rt.PathPrefix, rt.Upstream)
		}
		rt.upstream = u

		switch rt.Inject {
		case InjectNone, InjectIdentity:
		case injectDPoP:
			return nil, fmt.Errorf("route %q: inject: dpop went with the PDP backend; zero-pep-proxy hands no tokens to an application any more", rt.PathPrefix)
		default:
			return nil, fmt.Errorf("route %q: invalid inject %q", rt.PathPrefix, rt.Inject)
		}
		if rt.Gate == "" {
			// A route that says who may enter is not open, whatever it injects.
			rt.Gate = GateNone
			if rt.Inject == InjectIdentity || len(rt.Access) > 0 {
				rt.Gate = GateSnapshot
			}
		}
		switch rt.Gate {
		case GateNone, GateSnapshot, GateSession:
		default:
			return nil, fmt.Errorf("route %q: invalid gate %q", rt.PathPrefix, rt.Gate)
		}
		if rt.Gate == GateNone && (len(rt.Access) > 0 || rt.Inject != InjectNone) {
			return nil, fmt.Errorf("route %q: gate: none asks nobody to sign in, so it has no access rules and no identity", rt.PathPrefix)
		}
		if err := CheckExtraHeaders(rt.Headers); err != nil {
			return nil, fmt.Errorf("route %q: %w", rt.PathPrefix, err)
		}
		if len(rt.Headers) > 0 && rt.Inject != InjectIdentity {
			return nil, fmt.Errorf("route %q: headers needs inject: identity", rt.PathPrefix)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return len(out[i].PathPrefix) > len(out[j].PathPrefix)
	})
	return out, nil
}
