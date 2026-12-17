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

// Package proxy is an oauth2-proxy-style authentication gateway: it logs users in at the
// IDP-Dienst, at the IDPs of the TI's OpenID Federation and at plain OpenID providers, decides by rules who may
// enter, and exposes the oauth2-proxy endpoint contract (/oauth2/{auth,start,sign_in,callback,sign_out,…}), so it
// works behind Caddy in forward_auth mode and as a standalone gateway. Backlog doc-4 holds the history.
package proxy

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gematik/zero-lab/go/httpguard"
)

// Config configures the proxy server.
type Config struct {
	Backend        Backend       // where users log in
	SessionTTL     time.Duration // sliding session TTL (0 = 1h); ignored when the snapshot fast path is on
	CookieName     string        // session cookie name (default ZERO-PEP-SID)
	InsecureCookie bool          // drop the __Host- prefix + Secure for http dev; default is secure
	TemplateDir    string        // override the embedded UI templates (os.DirFS); "" = embedded

	// Snapshot fast path (docs/stateless-session-validation.md). When SnapshotKeyPath is set, /oauth2/auth
	// validates an encrypted snapshot cookie locally (no kv) for the whole session. Keys are read from files.
	SnapshotKeyPath         string        // base64 256-bit key file; "" disables the fast path
	SnapshotPreviousKeyPath string        // optional previous key file (rotation overlap)
	SnapshotTTL             time.Duration // = session absolute lifetime (0 = 8h)

	// Sessions and Revocations are the state replicas share. The host picks the backend and builds them; New
	// refuses to start without either rather than keep one in its own memory, which another replica would not
	// see. A sign-out or a rotation at one replica revokes the session ID at every other through Revocations.
	Sessions    SessionStore
	Revocations Revocations

	// Access is who may enter. New refuses to start without a rule: a provider may have accounts for everybody.
	Access Access

	// ExtraHeaders are the extra identity headers an application gets from /oauth2/auth, and from a route that
	// names none itself.
	ExtraHeaders []ExtraHeader

	// Hosts are the names this server answers for: the Host of a request, or :authority under HTTP/2, has to
	// be one of them, byte for byte and with its port, or the request is answered 421 before anything else
	// looks at it (server rule 28, headers). Empty checks nothing; a host that listens on a network sets it.
	Hosts []string

	// Routes, when non-empty, turn on standalone gateway mode: pep gates + reverse-proxies these upstreams
	// itself (no Caddy). Empty = forward_auth-only, unchanged. gate: snapshot routes require the snapshot fast
	// path (SnapshotKeyPath).
	Routes []Route

	// UpstreamTransport carries the gateway's requests to its upstreams. An https upstream needs it, verifying
	// under the profile of spec/pki-validation the host chose for it (titls' web profile for one on the
	// internet), and New refuses an https route without one. A plain http upstream, a service beside pep in the
	// same pod or network, has no TLS to verify and goes through Go's default transport when this is nil.
	UpstreamTransport http.RoundTripper

	// Clock is the time sessions, snapshots and revocations are judged at; nil means the system clock.
	Clock func() time.Time

	// Logger receives the proxy's operational events; nil logs nothing.
	Logger *slog.Logger
}

// DefaultSnapshotTTL is the snapshot lifetime, and — when the fast path is on — the session lifetime: the
// snapshot covers the whole session (forward_auth can't refresh the cookie), with instant revocation via the
// Revocations as the only early termination.
const DefaultSnapshotTTL = 8 * time.Hour

// Server serves the /oauth2/* endpoints over a Backend + session store.
type Server struct {
	sessions    *sessionManager
	cookie      *http.Cookie
	render      *renderer
	backend     Backend
	snap        *snapshotter // nil when the fast path is disabled (no key file)
	snapCookie  *http.Cookie // snapshot cookie template (only when snap != nil)
	snapTTL     time.Duration
	revocations Revocations
	gateway     *Gateway // nil in forward_auth-only mode (no Routes)
	access      Access
	extra       []ExtraHeader
	hosts       []string
	now         func() time.Time
	log         *slog.Logger
}

// New returns a Server for cfg. It fails without a Backend, Sessions or Revocations and on a key file that
// cannot be loaded.
func New(cfg Config) (*Server, error) {
	if cfg.Backend == nil {
		return nil, errors.New("proxy: backend is required")
	}
	if cfg.Sessions == nil || cfg.Revocations == nil {
		return nil, errors.New("proxy: Sessions and Revocations are required: the host supplies the state replicas share")
	}
	if err := cfg.Access.Validate(); err != nil {
		return nil, err
	}
	if err := CheckExtraHeaders(cfg.ExtraHeaders); err != nil {
		return nil, err
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "ZERO-PEP-SID"
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	r, err := newRenderer(cfg.TemplateDir, log)
	if err != nil {
		return nil, err
	}

	snapTTL := cfg.SnapshotTTL
	if snapTTL <= 0 {
		snapTTL = DefaultSnapshotTTL
	}
	now := cfg.Clock
	if now == nil {
		now = time.Now
	}
	snap, err := newSnapshotter(cfg.SnapshotKeyPath, cfg.SnapshotPreviousKeyPath, snapTTL)
	if err != nil {
		return nil, err
	}
	if snap != nil {
		snap.now = now
	}

	sessions := newSessionManager(cfg.Sessions, cfg.SessionTTL, log)
	sessions.now = now
	s := &Server{
		sessions:    sessions,
		cookie:      newCookieTemplate(cfg.CookieName, cfg.InsecureCookie),
		render:      r,
		backend:     cfg.Backend,
		snap:        snap,
		snapTTL:     snapTTL,
		revocations: cfg.Revocations,
		access:      cfg.Access,
		extra:       cfg.ExtraHeaders,
		hosts:       slices.Clone(cfg.Hosts),
		now:         now,
		log:         log,
	}
	if snap != nil {
		// The snapshot covers the whole session, so the stored session must live as long, and there is no sliding idle: pin both the idle and absolute TTLs to the snapshot lifetime.
		sessions.ttl = snapTTL
		sessions.maxLifetime = snapTTL
		s.snapCookie = newCookieTemplate(cfg.CookieName+"-SNAP", cfg.InsecureCookie)
		s.log.Info("snapshot fast path enabled", "ttl", snapTTL)
	}

	if len(cfg.Routes) > 0 {
		// Both names, whether or not the snapshot is in use: a browser can still hold one from before.
		ownCookies := []string{s.cookie.Name, newCookieTemplate(cfg.CookieName+"-SNAP", cfg.InsecureCookie).Name}
		deps := gatewayDeps{
			currentSession: s.currentSession, kind: s.backend.Kind, access: s.access, denied: s.renderDenied,
			extraHeaders: s.extra, ownCookies: ownCookies, transport: cfg.UpstreamTransport, log: log,
		}
		if snap != nil {
			deps.snapshotIdentity = s.snapshotIdentity
		}
		gw, err := newGateway(cfg.Routes, deps)
		if err != nil {
			return nil, fmt.Errorf("gateway: %w", err)
		}
		s.gateway = gw
		s.log.Info("standalone gateway enabled", "routes", len(cfg.Routes))
	}
	return s, nil
}

// Handler returns the /oauth2/* mux. Mount it at the root; in forward_auth mode Caddy reverse_proxies
// /oauth2/* here and forward_auths every other route to /oauth2/auth.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /oauth2/auth", s.handleAuth)
	mux.HandleFunc("GET /oauth2/start", s.handleStart)
	mux.HandleFunc("GET /oauth2/sign_in", s.handleSignIn)
	mux.HandleFunc("GET /oauth2/callback", s.handleCallback)
	mux.HandleFunc("GET /oauth2/poll", s.handlePoll)
	mux.HandleFunc("GET /oauth2/userinfo", s.handleUserinfo)
	mux.HandleFunc("GET /oauth2/sign_out", s.handleSignOut)
	mux.HandleFunc("POST /oauth2/sign_out", s.handleSignOut)
	// Backend-provided top-level routes (e.g. the OIDF entity statement at /.well-known/openid-federation).
	if rp, ok := s.backend.(routeProvider); ok {
		for _, rt := range rp.proxyRoutes() {
			mux.Handle(rt.Pattern, rt.Handler)
		}
	}
	// Standalone gateway mode: gate + reverse-proxy the configured upstreams. "/" is least-specific, so
	// /oauth2/* and the backend routes above always win.
	if s.gateway != nil {
		mux.Handle("/", s.gateway)
	}
	if len(s.hosts) == 0 {
		return mux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Server rule 28, headers: a request for a name this server was not configured with is not for it.
		// What it builds comes from its configured URLs either way; the check keeps a foreign name out of
		// the logic and out of what the gateway hands on as X-Forwarded-Host.
		if err := httpguard.Host(r, s.hosts); err != nil {
			respondGatewayJSON(w, http.StatusMisdirectedRequest, "invalid_request", "the host is not one this server answers for")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

type signInData struct {
	Providers []Provider
	ReturnTo  string
}

type errorData struct {
	Code        string
	Description string
	IDPIss      string // when set, "Try again" retries this provider
	ReturnTo    string
}

// signedOutData offers the sign-out at the provider, where the user stays signed in otherwise.
type signedOutData struct {
	ProviderSignOutURL string
}

type qrData struct {
	ProviderName string
	AuthURL      string
	QRImage      template.URL
	PollURL      string
	ReturnTo     string
}

// handleAuth is the forward_auth subrequest: 202 + identity headers for a user an access rule admits, 401 without a
// session (Caddy's handle_response then redirects to /oauth2/start?rd=), and 403 for a user no rule admits, with a
// page for a browser. access names the lists of rules to ask, separated by commas; without it any list admits.
func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	q, err := parameters(r, "access")
	if err != nil {
		// What this endpoint does not know may be a restriction another proxy has (oauth2-proxy's
		// allowed_groups), so ignoring it would admit whom the edge means to keep out.
		s.log.Error("forward_auth request with parameters this endpoint does not take, denying")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var names []string
	if q.Has("access") {
		names = strings.Split(q.Get("access"), ",")
		if s.access.unknown(names) != "" {
			s.log.Error("forward_auth request names access rules that do not exist, denying")
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	claims, ok := s.requestClaims(r)
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	kind := s.backend.Kind(text(claims, "iss"))
	if !s.access.admits(readIdentity(kind, claims), names) {
		if wantsHTML(r) {
			s.renderDenied(w)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if err := setIdentityHeaders(w.Header(), kind, claims, s.extra); err != nil {
		s.log.Error("forward_auth identity headers", "error", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// requestClaims resolves the user of r: from the snapshot, without a look at the store, for as long as the session
// lasts, and otherwise from the stored session. The subrequest cannot mint the snapshot anew (forward_auth), so the
// responses a browser gets itself do, those of the callback and the poll.
func (s *Server) requestClaims(r *http.Request) (map[string]any, bool) {
	if s.snap != nil {
		if c, err := r.Cookie(s.snapCookie.Name); err == nil {
			if claims, ok := s.snap.open(c.Value); ok {
				return claims.Identity, s.live(r.Context(), claims.SID)
			}
		}
	}
	sess, ok := s.currentSession(r)
	if !ok || !sess.Authenticated() {
		_, cookieErr := r.Cookie(s.cookie.Name)
		s.log.Debug("forward_auth deny", "uri", withoutQuery(r.Header.Get("X-Forwarded-Uri")),
			"cookie_present", cookieErr == nil, "session_found", ok)
		return nil, false
	}
	return sess.Identity, true
}

// snapshotIdentity resolves the user of r from the snapshot alone.
func (s *Server) snapshotIdentity(r *http.Request) (map[string]any, bool) {
	c, err := r.Cookie(s.snapCookie.Name)
	if err != nil {
		return nil, false
	}
	claims, ok := s.snap.open(c.Value)
	if !ok {
		return nil, false
	}
	return claims.Identity, s.live(r.Context(), claims.SID)
}

// live reports whether the session sid was not revoked. A snapshot outlives a sign-out by up to its lifetime, so it
// is never enough on its own; a revocation that cannot be checked denies.
func (s *Server) live(ctx context.Context, sid string) bool {
	revoked, err := s.revocations.Revoked(ctx, sid)
	if err != nil {
		s.log.Error("revocation check failed, denying", "session_ref", logRef(sid), "error", err)
	}
	return !revoked && err == nil
}

// setSnapshot mints the encrypted snapshot cookie for an authenticated session, on a browser-direct response
// (callback / poll). No-op when the fast path is disabled.
func (s *Server) setSnapshot(w http.ResponseWriter, sess *Session) {
	if s.snap == nil {
		return
	}
	tok, err := s.snap.mint(sess.ID, sess.Identity)
	if err != nil {
		s.log.Warn("mint snapshot failed", "session_ref", logRef(sess.ID), "error", err)
		return
	}
	setCookie(w, s.snapCookie, tok)
}

// sortProviders orders the chooser list: oidc + idpd keep their configured order at the top, and the OIDF
// federation IdPs (typically many) are sorted by label. The browser then pins the last-used provider above
// all (localStorage) and fuzzy-filters.
func sortProviders(providers []Provider) {
	sort.SliceStable(providers, func(i, j int) bool {
		oi, oj := providers[i].Type == KindOIDF, providers[j].Type == KindOIDF
		if oi != oj {
			return !oi
		}
		if oi {
			return strings.ToLower(providers[i].Name) < strings.ToLower(providers[j].Name)
		}
		return false
	})
}

// withoutQuery keeps an authorization URL loggable: its query carries state, nonce and the
// PKCE challenge or a request_uri, which stay out of logs (servers rule 5).
func withoutQuery(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.RawQuery, u.Fragment = "", ""
	return u.String()
}

// handleSignIn renders the provider chooser.
func (s *Server) handleSignIn(w http.ResponseWriter, r *http.Request) {
	q, err := parameters(r, "rd")
	if err != nil || checkReturnTo(q.Get("rd")) != nil {
		s.renderInvalidRequest(w)
		return
	}
	rd := q.Get("rd")
	providers, err := s.backend.Providers(r.Context())
	if err != nil {
		s.renderFailure(w, "providers_error", "The identity providers are not available.", err, "", rd)
		return
	}
	sortProviders(providers)
	s.render.render(w, http.StatusOK, "sign_in.html", signInData{Providers: providers, ReturnTo: rd})
}

// handleStart begins a login: it creates a pending session, binds the cookie, and either redirects to the
// IdP (Mode "redirect") or renders the decoupled QR (Mode "decoupled", OIDF). With no idp_iss it
// auto-starts a single configured provider or shows the chooser.
func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	q, err := parameters(r, "rd", "idp_iss")
	if err != nil || checkReturnTo(q.Get("rd")) != nil {
		s.renderInvalidRequest(w)
		return
	}
	rd := q.Get("rd")

	idpIss := q.Get("idp_iss")
	if idpIss != "" {
		// An issuer the chooser does not list is none a login starts at; the backend is not asked about it.
		providers, err := s.backend.Providers(r.Context())
		if err != nil {
			s.renderFailure(w, "providers_error", "The identity providers are not available.", err, "", rd)
			return
		}
		if !slices.ContainsFunc(providers, func(p Provider) bool { return p.Issuer == idpIss }) {
			s.renderInvalidRequest(w)
			return
		}
	}
	if idpIss == "" {
		if def := s.backend.DefaultIssuer(); def != "" {
			idpIss = def
		} else {
			dest := "/oauth2/sign_in"
			if rd != "" {
				dest += "?rd=" + url.QueryEscape(rd)
			}
			http.Redirect(w, r, dest, http.StatusFound)
			return
		}
	}

	// A login another site starts in a signed-in browser would replace that browser's session with a pending one,
	// a sign-out by the back door: such a request goes where it was headed instead (RFC 9700 Section 2.1).
	if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
		if current, ok := s.currentSession(r); ok && current.Authenticated() {
			dest := rd
			if dest == "" {
				dest = "/"
			}
			http.Redirect(w, r, dest, http.StatusFound) //nolint:gosec // G710: rd passed checkReturnTo above, a local path of this origin only
			return
		}
	}

	sess := s.sessions.create()
	sess.ReturnTo = rd
	start, err := s.backend.StartLogin(r.Context(), sess, idpIss)
	if err != nil {
		s.renderFailure(w, "login_failed", loginNotStarted, err, idpIss, rd)
		return
	}
	sess.LoginMode = start.Mode
	if err := s.sessions.save(r.Context(), sess); err != nil {
		s.renderFailure(w, "server_error", loginNotCompleted, err, idpIss, rd)
		return
	}
	setCookie(w, s.cookie, sess.token)

	s.log.Info("login start", "session_ref", logRef(sess.ID), "idp_iss", idpIss, "mode", start.Mode, "auth_endpoint", withoutQuery(start.AuthURL))

	var name string
	if start.Provider != nil {
		name = start.Provider.Name
	}
	switch start.Mode {
	case "decoupled": // OIDF — QR for a second device + on-device redirect, polled
		img, err := qrImage(start.AuthURL)
		if err != nil {
			s.renderFailure(w, "qr_error", loginNotStarted, err, idpIss, rd)
			return
		}
		s.render.render(w, http.StatusOK, "qr.html", qrData{
			ProviderName: name, AuthURL: start.AuthURL, QRImage: img,
			PollURL: "/oauth2/poll", ReturnTo: sess.ReturnTo,
		})
	case "authenticator": // idpd — open the authenticator:// app on this device + poll
		s.render.render(w, http.StatusOK, "authenticator.html", qrData{
			ProviderName: name, AuthURL: start.AuthURL,
			PollURL: "/oauth2/poll", ReturnTo: sess.ReturnTo,
		})
	default:
		http.Redirect(w, r, start.AuthURL, http.StatusFound)
	}
}

// handlePoll reports decoupled-login progress for the cookie-bound session: 200 once authenticated (with
// the return-to target), 202 while pending, 403 when the login succeeded and no access rule admits
// the user, 401 when there is no session. See DESIGN.md §3 — the cookie
// correlates the waiting browser, state correlates the out-of-band callback (cf. RFC 8628 / OIDC CIBA).
func (s *Server) handlePoll(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.currentSession(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"authenticated": false})
		return
	}
	if sess.Denied {
		s.sessions.remove(r.Context(), sess)
		expireCookie(w, s.cookie)
		writeJSON(w, http.StatusForbidden, map[string]any{"authenticated": false, "denied": true})
		return
	}
	if sess.Authenticated() {
		dest := sess.ReturnTo
		if dest == "" {
			dest = "/"
		}
		// Decoupled flow: the callback completed on the other device, so the id wasn't rotated there. Rotate
		// now on this cookie-owning device (anti-fixation), revoke the old id, re-bind the cookie, and mint the
		// snapshot before handing back control.
		oldID := sess.ID
		if err := s.sessions.rotate(r.Context(), sess); err != nil {
			s.log.Warn("session rotation failed", "session_ref", logRef(sess.ID), "error", err)
		} else {
			s.revoke(r.Context(), oldID)
			setCookie(w, s.cookie, sess.token)
			s.setSnapshot(w, sess)
		}
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "return_to": dest})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"authenticated": false})
}

// handleUserinfo returns the current session's identity claims (never raw tokens).
func (s *Server) handleUserinfo(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.currentSession(r)
	if !ok || !sess.Authenticated() {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"authenticated": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "identity": sess.Identity})
}

// writeJSON sends v with status, or a bare 500 when v cannot be encoded rather than status with an empty body. Map
// members are sorted, so the same value is always the same body.
func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

// handleCallback is the redirect_uri: it completes the login (by OAuth state) and returns to rd. A redirect
// login completes only in the browser holding the cookie from /oauth2/start; a cross-device one completes
// without it, and the cookie is not set there (DESIGN.md §3).
func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	// Every answer is served at the URL that carries code and state: it is neither kept by a cache nor named
	// in the Referer of what the page loads or links to (RFC 9700 Section 4.2.4).
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// The authorization response is the identity provider's: a parameter this server does not know is
	// ignored, one that occurs twice is refused (RFC 6749 Section 3.1).
	q, err := parameters(r)
	if err != nil {
		s.renderInvalidRequest(w)
		return
	}
	// Resolve the session by state first so error pages know which provider to retry.
	sess, serr := s.sessions.takeByState(r.Context(), q.Get("state"))
	var idpIss, rd string
	if serr == nil {
		idpIss, rd = sess.IDPIss, sess.ReturnTo
		// takeByState consumed the state. The session is saved without it, or a later save would index it again.
		sess.State = ""
		if err := s.sessions.save(r.Context(), sess); err != nil {
			s.renderFailure(w, "server_error", loginNotCompleted, err, idpIss, rd)
			return
		}
	}
	if e := q.Get("error"); e != "" {
		s.log.Warn("identity provider refused the login", "idp_iss", idpIss, "error", oauthErrorCode(e))
		s.renderError(w, "login_failed", "The identity provider refused the login.", idpIss, rd)
		return
	}
	if serr != nil {
		s.renderError(w, "invalid_state", "unknown or expired login state", "", "")
		return
	}
	// RFC 9700 Section 2.1.1: a redirect login is bound to the browser that started it. Without that browser's
	// cookie the callback may be a victim's, lured to an authorization URL another browser started; redeeming
	// its code would sign the starter in as the victim. The session is removed with its state, so the code is
	// never redeemed for it.
	owns := s.requestOwnsSession(r, sess)
	if !owns && !crossDevice(sess.LoginMode) {
		s.sessions.remove(r.Context(), sess)
		s.log.Warn("login callback refused: not from the browser that started it", "idp_iss", idpIss)
		s.renderError(w, "invalid_state", "unknown or expired login state", idpIss, rd)
		return
	}
	if err := s.backend.Complete(r.Context(), sess, q.Get("code")); err != nil {
		s.renderFailure(w, "exchange_failed", loginNotCompleted, err, idpIss, rd, q.Get("code"), q.Get("state"))
		return
	}
	kind := s.backend.Kind(text(sess.Identity, "iss"))
	if !s.access.admits(readIdentity(kind, sess.Identity), nil) {
		s.log.Warn("login refused: no access rule admits the user", "session_ref", logRef(sess.ID), "idp_iss", idpIss)
		sess.Identity, sess.Denied = nil, true
		if owns {
			s.sessions.remove(r.Context(), sess)
			expireCookie(w, s.cookie)
		} else if err := s.sessions.save(r.Context(), sess); err != nil {
			s.renderFailure(w, "server_error", loginNotCompleted, err, idpIss, rd)
			return
		}
		s.renderDenied(w)
		return
	}
	if err := s.sessions.save(r.Context(), sess); err != nil {
		s.renderFailure(w, "server_error", loginNotCompleted, err, idpIss, rd)
		return
	}
	dest := sess.ReturnTo
	if dest == "" {
		dest = "/"
	}

	// Decoupled (OIDF QR) flow: this callback landed on a second device that scanned the QR and never started
	// the login here, so it holds no session cookie — redirecting it to rd is meaningless, and it can't rotate
	// the cookie. Show a success page; the originating device (polling /oauth2/poll) proceeds to rd and rotates
	// the id there.
	if !owns {
		s.log.Info("login complete", "session_ref", logRef(sess.ID), "idp_iss", sess.IDPIss, "decoupled", true)
		s.render.render(w, http.StatusOK, "complete.html", nil)
		return
	}
	// On-device: now that the user is authenticated, rotate the session id (anti-fixation), revoke the old id
	// (kills any old snapshot), re-bind the cookie, and mint a fresh snapshot before returning to rd.
	oldID := sess.ID
	if err := s.sessions.rotate(r.Context(), sess); err != nil {
		s.renderFailure(w, "server_error", loginNotCompleted, err, idpIss, rd)
		return
	}
	s.revoke(r.Context(), oldID)
	setCookie(w, s.cookie, sess.token)
	s.setSnapshot(w, sess)
	s.log.Info("login complete", "session_ref", logRef(sess.ID), "idp_iss", sess.IDPIss, "return_to", dest)
	http.Redirect(w, r, dest, http.StatusFound)
}

// crossDevice says a login of mode may complete in a browser without the session's cookie: the decoupled
// (OIDF QR) login completes on a second device, and the authenticator login in the app the deep link opened. What
// guards them instead is in DESIGN.md (cross-device logins).
func crossDevice(mode string) bool {
	return mode == "decoupled" || mode == "authenticator"
}

// requestOwnsSession reports whether the request carries the session cookie set at /oauth2/start for this
// session — true on the device that began the login, false on a second device in the decoupled flow.
func (s *Server) requestOwnsSession(r *http.Request, sess *Session) bool {
	c, err := r.Cookie(s.cookie.Name)
	return err == nil && hashToken(c.Value) == sess.ID
}

// signOutTimeout bounds the store calls of a sign-out, which no longer end with the request.
const signOutTimeout = 5 * time.Second

// handleSignOut clears the session, but only on a request this server's own pages or the user made: a sign-out any
// site can trigger with a link or an image is logout CSRF (RFC 9700 Section 2.1, RFC 6819 Section 4.4.1.8). The
// browser says where a request comes from in Sec-Fetch-Site. A GET from this origin or typed by the user ("none")
// signs out and renders signed_out.html; any other GET, a header missing included, renders sign_out.html, whose form
// POSTs from this origin. A POST signs out when it comes from this origin or carries X-Requested-With, which a
// cross-site page cannot set without CORS; an XHR gets 204, a form signed_out.html.
func (s *Server) handleSignOut(w http.ResponseWriter, r *http.Request) {
	site := r.Header.Get("Sec-Fetch-Site")
	xhr := r.Header.Get("X-Requested-With") != ""
	switch {
	case r.Method == http.MethodGet && site != "same-origin" && site != "none":
		s.render.render(w, http.StatusOK, "sign_out.html", nil)
		return
	case r.Method == http.MethodPost && !xhr && site != "same-origin":
		http.Error(w, "sign-out from another site refused", http.StatusForbidden)
		return
	}
	// A browser that navigates away right after the request cancels it; a sign-out cut short would leave a
	// session that still authenticates. The bound keeps a stalled store from holding the handler instead.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), signOutTimeout)
	defer cancel()
	var providerURL string
	if sess, ok := s.currentSession(r.WithContext(ctx)); ok {
		if b, ok := s.backend.(providerSignOut); ok && sess.Authenticated() {
			providerURL = b.signOutURL(sess.IDPIss)
		}
		_ = s.sessions.deleteByID(ctx, sess.ID)
		s.revoke(ctx, sess.ID) // instant: any valid snapshot for this sid is rejected on the fast path
	}
	expireCookie(w, s.cookie)
	if s.snapCookie != nil {
		expireCookie(w, s.snapCookie)
	}
	if !xhr {
		s.render.render(w, http.StatusOK, "signed_out.html", signedOutData{ProviderSignOutURL: providerURL})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) currentSession(r *http.Request) (*Session, bool) {
	c, err := r.Cookie(s.cookie.Name)
	if err != nil {
		return nil, false
	}
	sess, err := s.sessions.byToken(r.Context(), c.Value)
	if err != nil {
		return nil, false
	}
	return sess, true
}

// revoke ends sid at every replica for as long as a snapshot naming it can be valid. It runs to the end when the
// browser goes away mid-request, as the session it ends is gone already.
func (s *Server) revoke(ctx context.Context, sid string) {
	if err := s.revocations.Revoke(context.WithoutCancel(ctx), sid, s.now().Add(s.snapTTL)); err != nil {
		s.log.Warn("revocation did not reach every replica", "session_ref", logRef(sid), "error", err)
	}
}

// renderError renders the error page. idpIss (when non-empty) makes "Try again" retry that provider;
// returnTo is carried through both actions.
func (s *Server) renderError(w http.ResponseWriter, code, description, idpIss, returnTo string) {
	s.render.render(w, http.StatusBadRequest, "error.html", errorData{
		Code: code, Description: description, IDPIss: idpIss, ReturnTo: returnTo,
	})
}

// What a browser reads of a failed login.
const (
	loginNotStarted   = "The login could not be started."
	loginNotCompleted = "The login could not be completed."
)

// renderFailure shows the browser description alone and logs err. secrets are values of this request, redacted should
// an error still echo one.
func (s *Server) renderFailure(w http.ResponseWriter, code, description string, err error, idpIss, returnTo string, secrets ...string) {
	detail := err.Error()
	for _, secret := range secrets {
		if secret != "" {
			detail = strings.ReplaceAll(detail, secret, "[redacted]")
		}
	}
	s.log.Error(description, "code", code, "idp_iss", idpIss, "error", detail)
	s.renderError(w, code, description, idpIss, returnTo)
}

// renderDenied tells a browser that its user is signed in and may not enter. It names no rule.
func (s *Server) renderDenied(w http.ResponseWriter) {
	s.render.render(w, http.StatusForbidden, "denied.html", nil)
}

// renderInvalidRequest answers a request whose parameters are not what the endpoint takes. It names no
// parameter and no value: both are the peer's (server rule 14).
func (s *Server) renderInvalidRequest(w http.ResponseWriter) {
	s.renderError(w, "invalid_request", "The request is not one this page takes.", "", "")
}

var errParameters = errors.New("the parameters are not what the endpoint takes")

// parameters reads the query of r as the endpoint declares it (server rule 28, parameters): the query has to
// decode, each parameter occurs at most once (RFC 6749 Section 3.1), and, when known is given, none has
// another name. An endpoint of ours declares its parameters; one that takes another party's response (the
// callback) passes none and reads what it knows.
func parameters(r *http.Request, known ...string) (url.Values, error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || httpguard.Single(values) != nil {
		return nil, errParameters
	}
	if known != nil {
		for name := range values {
			if !slices.Contains(known, name) {
				return nil, errParameters
			}
		}
	}
	return values, nil
}

// maxReturnToBytes bounds rd. It travels in a query and is kept in the session record.
const maxReturnToBytes = 2048

var errReturnTo = errors.New("rd is no path of the application")

// checkReturnTo holds the rd= return-to to its grammar, against open redirects and login loops: a local
// absolute path that is not one of pep's own /oauth2/* endpoints. An empty one is none and passes; callers
// then return to "/". Returning into /oauth2/* bounces the browser back into the auth flow instead of the
// app, and it is how a forward_auth that fails to exclude /oauth2/* accretes an ever-growing
// rd=/oauth2/start?rd=/oauth2/start?… A backslash and a control character are refused anywhere: a browser
// reads the first as a slash and drops a tab or a line break, so a backslash or a tab after the first slash
// would make the rest a host. It is valid UTF-8, since the session record that keeps it is JSON. What does not
// pass is refused, not repaired (server rule 28).
func checkReturnTo(rd string) error {
	if rd == "" {
		return nil
	}
	if len(rd) > maxReturnToBytes || !utf8.ValidString(rd) || !strings.HasPrefix(rd, "/") || strings.HasPrefix(rd, "//") {
		return errReturnTo
	}
	for i := 0; i < len(rd); i++ {
		if c := rd[i]; c < 0x20 || c == 0x7f || c == '\\' {
			return errReturnTo
		}
	}
	u, err := url.Parse(rd)
	if err != nil {
		return errReturnTo
	}
	if p := path.Clean(u.Path); p == "/oauth2" || strings.HasPrefix(p, "/oauth2/") {
		return errReturnTo
	}
	return nil
}
