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
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"

	"github.com/gematik/zero-lab/go/httpguard"
)

// gatewayDeps are what the gateway needs from the Server.
type gatewayDeps struct {
	// currentSession and snapshotIdentity resolve a request's user for the two gates; snapshotIdentity is nil when
	// the snapshot is off.
	currentSession   func(*http.Request) (*Session, bool)
	snapshotIdentity func(*http.Request) (map[string]any, bool)
	// kind is the kind of the provider an issuer has in the configuration.
	kind   func(issuer string) Kind
	access Access
	// denied answers a browser that is signed in and that no rule admits.
	denied func(http.ResponseWriter)
	// extraHeaders are the extra identity headers of a route that names none itself.
	extraHeaders []ExtraHeader
	// ownCookies are the names of the cookies this server sets; none of them is forwarded to an upstream.
	ownCookies []string
	// transport reaches the upstreams; nil is only allowed when none is https.
	transport http.RoundTripper
	// log receives the gateway's events.
	log *slog.Logger
}

// Gateway gates and reverse-proxies the configured routes: it resolves the user, asks the access rules and hands the
// identity to the upstream. Mounted on the Server mux after /oauth2/*, active only when routes are configured.
type Gateway struct {
	deps   gatewayDeps
	routes []Route
}

func newGateway(routes []Route, deps gatewayDeps) (*Gateway, error) {
	validated, err := validateRoutes(routes)
	if err != nil {
		return nil, err
	}
	for _, rt := range validated {
		if rt.upstream.Scheme == "https" && deps.transport == nil {
			return nil, fmt.Errorf("route %q: https upstream without an upstream transport: its TLS would be verified by no profile", rt.PathPrefix)
		}
		if rt.Gate == GateSnapshot && deps.snapshotIdentity == nil {
			return nil, fmt.Errorf("route %q uses gate: snapshot, but the snapshot fast path is not configured (set the session key)", rt.PathPrefix)
		}
		if name := deps.access.unknown(rt.Access); name != "" {
			return nil, fmt.Errorf("route %q names the access rules %q, which do not exist", rt.PathPrefix, name)
		}
	}
	g := &Gateway{deps: deps, routes: validated}
	for i := range g.routes {
		g.routes[i].proxy = g.newProxy(&g.routes[i])
	}
	return g, nil
}

// match finds the route of an escaped path that httpguard.CheckPath accepted: the longest prefix that holds it
// on a segment boundary, compared as received.
func (g *Gateway) match(escaped string) *Route {
	for i := range g.routes {
		if httpguard.HasPrefix(escaped, g.routes[i].PathPrefix) {
			return &g.routes[i]
		}
	}
	return nil
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Server rule 28, "Method and path": a path is matched as received. An encoded separator or dot segment
	// that an upstream would resolve could otherwise reach a gated route through an open one.
	if err := httpguard.Path(r); err != nil {
		respondGatewayJSON(w, http.StatusBadRequest, "invalid_request", "the path is not canonical")
		return
	}
	rt := g.match(r.URL.EscapedPath())
	if rt == nil {
		http.NotFound(w, r)
		return
	}
	if rt.Gate == GateNone {
		rt.proxy.ServeHTTP(w, r)
		return
	}
	claims, ok := g.claims(rt, r)
	if !ok {
		g.handleUnauthenticated(w, r)
		return
	}
	kind := g.deps.kind(text(claims, "iss"))
	if !g.deps.access.admits(readIdentity(kind, claims), rt.Access) {
		if wantsHTML(r) {
			g.deps.denied(w)
			return
		}
		respondGatewayJSON(w, http.StatusForbidden, "access_denied", "no access rule admits this user")
		return
	}
	if rt.Inject == InjectIdentity {
		r = r.WithContext(context.WithValue(r.Context(), injectionCtxKey{}, &injection{kind: kind, claims: claims}))
	}
	rt.proxy.ServeHTTP(w, r)
}

// claims resolves the user of r by the gate of rt.
func (g *Gateway) claims(rt *Route, r *http.Request) (map[string]any, bool) {
	if rt.Gate == GateSnapshot {
		return g.deps.snapshotIdentity(r)
	}
	sess, ok := g.deps.currentSession(r)
	if !ok || !sess.Authenticated() {
		return nil, false
	}
	return sess.Identity, true
}

func (g *Gateway) newProxy(rt *Route) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: g.deps.transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			if rt.StripPrefix {
				// The prefix comes off the path as received, before SetURL joins it to the upstream's path, so
				// what is forwarded is the upstream's path and the rest of a canonical path, nothing decoded
				// again.
				rest := strings.TrimPrefix(pr.In.URL.EscapedPath(), strings.TrimSuffix(rt.PathPrefix, "/"))
				if rest == "" {
					rest = "/"
				}
				path, err := url.PathUnescape(rest)
				if err != nil {
					path = rest
				}
				pr.Out.URL.Path, pr.Out.URL.RawPath = path, rest
			}
			pr.SetURL(rt.upstream)
			pr.SetXForwarded()

			// Never let a client forge identity or authorization to the upstream.
			pr.Out.Header.Del("Authorization")
			removeIdentityHeaders(pr.Out.Header)
			// The session cookie and the snapshot are the user's credential towards this server. An upstream
			// gets the identity, never what would let it act as the browser (RFC 9700 Section 4.9).
			withoutCookies(pr.Out.Header, g.deps.ownCookies)

			if inj, ok := pr.In.Context().Value(injectionCtxKey{}).(*injection); ok {
				extra := rt.Headers
				if extra == nil {
					extra = g.deps.extraHeaders
				}
				if err := setIdentityHeaders(pr.Out.Header, inj.kind, inj.claims, extra); err != nil {
					g.deps.log.Error("gateway identity headers", "route", rt.PathPrefix, "error", err)
				}
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			g.deps.log.Error("gateway upstream unreachable", "upstream", rt.upstream.String(), "error", err)
			respondGatewayJSON(w, http.StatusBadGateway, "bad_gateway", "upstream unavailable")
		},
	}
}

func (g *Gateway) handleUnauthenticated(w http.ResponseWriter, r *http.Request) {
	if wantsHTML(r) {
		loginURL := "/oauth2/sign_in"
		// A request URI that is no return-to the login takes (a backslash in it, one of /oauth2) is left
		// out, and the login returns to "/".
		if rd := r.URL.RequestURI(); checkReturnTo(rd) == nil {
			loginURL += "?rd=" + url.QueryEscape(rd)
		}
		http.Redirect(w, r, loginURL, http.StatusFound)
		return
	}
	respondGatewayJSON(w, http.StatusUnauthorized, "unauthorized", "authentication required")
}

func wantsHTML(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

func respondGatewayJSON(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

type injectionCtxKey struct{}

// injection is the user a route hands to its upstream.
type injection struct {
	kind   Kind
	claims map[string]any
}

// withoutCookies removes the cookies with one of names from the Cookie fields of h and leaves every other
// cookie-pair as it was received, in order (RFC 6265 Section 4.2.1). A field left without a pair is removed.
func withoutCookies(h http.Header, names []string) {
	fields := h.Values("Cookie")
	if len(fields) == 0 || len(names) == 0 {
		return
	}
	kept := fields[:0:0]
	for _, field := range fields {
		var pairs []string
		for pair := range strings.SplitSeq(field, ";") {
			pair = strings.TrimSpace(pair)
			name, _, _ := strings.Cut(pair, "=")
			if pair == "" || slices.Contains(names, strings.TrimSpace(name)) {
				continue
			}
			pairs = append(pairs, pair)
		}
		if len(pairs) > 0 {
			kept = append(kept, strings.Join(pairs, "; "))
		}
	}
	h.Del("Cookie")
	for _, field := range kept {
		h.Add("Cookie", field)
	}
}
