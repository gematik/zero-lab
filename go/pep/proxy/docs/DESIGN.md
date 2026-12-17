# pep/proxy — design & references

`pep/proxy` is a login gateway after the model of oauth2-proxy: it logs users in at the IDP-Dienst, at the IDPs of the
TI's OpenID Federation and at plain OpenID providers, decides who may enter, and gates an application behind an edge
(forward_auth) or as its reverse proxy. This note records the design of the session, the login and the access rules,
and the standards they follow.

## 1. Server-side session, no tokens

`/oauth2/start` creates a **server-side session** (in `kv`) and binds the browser to it with an opaque, `HttpOnly`
cookie holding only a random token. The session keeps the claims of the verified ID token. The access and refresh
tokens of the provider are dropped once the ID token is verified: the application is handed the identity and never a
token, so nothing would use them.

The session cookie follows standard cookie hardening:

- **RFC 6265bis** (*Cookies: HTTP State Management Mechanism*) — `__Host-` prefix, `Secure`, `HttpOnly`,
  `SameSite`. We use `SameSite=Lax` deliberately (see §4) and `__Host-`+`Secure` in production.
- **OWASP Session Management Cheat Sheet / ASVS v4 (V3 Session Management)** — opaque high-entropy session
  id (KSUID), server-side state, sliding idle TTL, `HttpOnly`.

The authorization-code flow itself:

- **RFC 6749** (*OAuth 2.0*) + **RFC 7636** (*PKCE*, `S256`) + **RFC 9700** (*OAuth 2.0 Security Best Current
  Practice*). The `state` parameter is the per-login CSRF/correlation nonce (RFC 6749 §10.12, RFC 9700).

## 2. forward_auth gate + identity headers

`/oauth2/auth` is a subrequest endpoint: `202` + identity headers when the cookie resolves an authenticated
session, bare `401` otherwise. This is the **external/subrequest authorization** pattern:

- nginx `ngx_http_auth_request_module` and **Caddy `forward_auth`** — a reverse proxy calls an auth endpoint
  per request and forwards/denies based on its status.
- The `X-Auth-Request-User`, `-Email`, `-Groups` and `-Preferred-Username` header names follow the **oauth2-proxy**
  convention, so existing Caddy and nginx snippets work; `-Profession` and `-Organization` are the TI's.

### One identity from three kinds of login

Each kind of provider names the same things differently, and only some of them may say them:

| Identity | IDP-Dienst (A_20524-07) | Federation (A_22989-02) | Plain OpenID provider |
| --- | --- | --- | --- |
| subject | `sub` | `sub` | `sub` |
| TI identifier | `idNummer` | `urn:telematik:claims:id` | none |
| profession | `professionOID` | `urn:telematik:claims:profession` | none |
| organization (IK) | `organizationIK` | `urn:telematik:claims:organization` | none |
| address, groups, user name | none | none | `email` with `email_verified: true`, `groups`, `preferred_username` |

The kind comes from the configuration, by the issuer of the verified ID token, and never from the claims: a plain
provider that sends `professionOID` gives nobody a profession. An issuer that is not configured by itself is an IDP of
the federation when one is configured, and nobody's otherwise. So a session of a plain provider that was removed from
the configuration beside a federation is read as one of the federation until it ends.

The TI identifier may be a KVNR, and the full claims hold it. Both go to the application only where the deployment or
the route asks for them (servers.md rule 20).

### Who may enter

A provider may have an account for everybody, so a login proves who somebody is and not that they may enter. The access
rules say that, and the server does not start without one. They are asked when the login completes, where nobody whom no
rule admits gets a session, and again at every request, so a changed rule holds for the sessions that exist. An edge
that names a list of rules that does not exist, or sends a parameter `/oauth2/auth` does not know, gets 403: it meant to
restrict.

zaddy's `session_cookie` reads the same snapshot and does not know the rules. It admits whoever got a session, so a
route of zaddy that needs a narrower rule has to state it itself.

## 3. Decoupled (cross-device) login + polling

For providers where the authorization completes **out-of-band** — OIDF on a second device via a scanned QR,
or idpd via the gematik Authenticator app — the originating browser cannot follow a single redirect chain.
Instead it lands on a wait page (`qr.html` / `authenticator.html`) that **polls** `/oauth2/poll` until the
session becomes authenticated, then navigates to the return-to target.

This decoupled-and-poll shape is **modeled on** (not a literal implementation of) the standardized
cross-device flows:

- **RFC 8628** (*OAuth 2.0 Device Authorization Grant*) — the canonical "show a code/QR here, authorize on
  another device, **poll** until done" pattern. Our `/oauth2/poll` returning `202`
  (`authenticated:false`, i.e. RFC 8628 `authorization_pending`) vs `200` (`authenticated:true`) mirrors its
  token-endpoint polling (RFC 8628 §3.4–3.5). We differ in that pep polls *its own* session, not a device
  token endpoint.
- **OpenID Connect CIBA** (*Client-Initiated Backchannel Authentication*) — decoupled authentication with
  **poll / ping / push** token delivery. pep's wait-page polling is the spirit of CIBA **poll mode**, with
  the authorization result arriving via the redirect/callback rather than a CIBA backchannel response.

### Correlation: cookie for the browser, `state` for the callback

The decoupled flow has two independent channels that must be tied to the same session:

| channel | who | correlates by |
| --- | --- | --- |
| **poll** (`/oauth2/poll`) | the waiting browser (1st device / tab) | the **session cookie** set at `/oauth2/start` |
| **completion** (`/oauth2/callback?code&state`) | the 2nd device (OIDF QR) or the Authenticator app (idpd) | the OAuth **`state`** (`sessions.byState`) |

`/oauth2/callback` fills `sess.Identity` on the session identified by `state`; the next poll resolves that
same session by cookie and sees it authenticated. So the cookie binds the browser that will be logged in,
and `state` (RFC 6749 §10.12 / RFC 9700) binds the out-of-band completion to it.

### Who may complete a login

`/oauth2/start` records the login's mode on the session (`login_mode`), and the callback applies its rule
before it redeems the code:

- **redirect** (plain OIDC): the callback must carry the
  cookie of the session its `state` names (RFC 9700 §2.1.1). Without it, the session and its `state` are
  removed and the code is never redeemed, so a victim lured to an authorization URL another browser started
  cannot sign that browser in. A session stored without a mode gets this rule.
- **decoupled** (OIDF QR) and **authenticator** (idpd): the login completes on a second device or in the app
  the deep link opened, which hold no cookie by design. The `state` alone names the session.

### Cross-device risk that remains

A cross-device login cannot be bound to the browser that started it, so the attack the cookie check stops
for redirect logins stays possible in principle (draft-ietf-oauth-cross-device-security, "cross-device
consent phishing"): an attacker starts a login, hands a victim the QR code or the deep link, and if the
victim confirms it, the attacker's browser holds a session with the victim's identity. In force against it:

- the `state` index lives for `LoginStateTTL` (15 minutes) and is used once, so a started login is good for
  one completion within that window;
- nothing completes without the victim confirming the login on their own device, at the identity provider
  or in the gematik Authenticator;
- only the cookie holder learns the outcome (`/oauth2/poll`), and the session id is rotated there.

pep cannot detect that the person who confirms is not the person who started; the remaining defence is that
user's attention. A shorter window for cross-device logins would narrow it further.

### Mix-up: a gap accepted for now

All providers answer at one `/oauth2/callback`, and the callback does not learn which authorization server
sent the code: none of the TI's providers sends the `iss` of RFC 9207 or announces
`authorization_response_iss_parameter_supported` (the IDP-Dienst, TK, RISE and BITMARCK federation IdPs, as of
November 2026), and no gematik specification asks for it. RFC 9700 Section 2.1 requires a mix-up defence for a
client of several authorization servers, by `iss` or by a redirect URI per issuer. Neither is built (maintainer,
2026-11-22). In force against it: a callback redeems its code only at the token endpoint of the provider the
session's `state` names, never one the response chooses; federation providers are admitted only from the
master's signed IdP list, so an attacker's server has to be a federation member; and the ID token's `iss` must
be that provider.

### Security properties

- `/oauth2/poll` only ever returns `{authenticated, return_to}` to the **cookie holder** — never
  identity claims; identity is exposed only via `/oauth2/userinfo` (claims) to the
  authenticated session.
- `return_to` is validated as a local path (open-redirect guard) at `/oauth2/start`.
- `state` is single-use per login session and high-entropy; PKCE (`S256`) binds the code exchange.
- `sign_out` ends a session only on a request from this origin or typed by the user (`Sec-Fetch-Site` `same-origin`
  or `none`) or an XHR with `X-Requested-With`; any other GET only renders a confirmation form, so another site
  cannot sign a user out. A cross-site `/oauth2/start` in a signed-in browser redirects to its `rd` instead of
  replacing the session (RFC 9700 Section 2.1).

## 4. Why `SameSite=Lax` (not Strict)

The login returns from the IdP cross-site (a top-level GET navigation). A `Strict` cookie is withheld on
that landing request, so the session would look absent and the forward_auth gate would loop. `Lax` sends the
cookie on top-level GET navigations while still blocking it on cross-site subrequests; state-changing
endpoints (`sign_out`) add the `X-Requested-With` check. This matches the **OWASP** and **RFC 6265bis**
guidance for session cookies in redirect-based login.

## 5. Stateless validation on the hot path (planned)

§2 currently resolves the session with a `kv` read **per request**. For horizontally-scaled deployments with
an instant-revocation requirement this is being replaced by a signed **session-snapshot cookie** (verified
locally on `/oauth2/auth`, no `kv`) plus an in-memory **revoked-session set** synced over a `kv` pub/sub bus
(with a durable backstop) for fleet-wide instant revocation — the "cookie caching" / hybrid-session pattern.
`kv` then sees ~one read per snapshot-TTL per session instead of one per request. Decision + plan:
[`docs/stateless-session-validation.md`](docs/stateless-session-validation.md).

## References

- RFC 6749 — OAuth 2.0 (auth-code flow, `state` §10.12)
- RFC 7636 — PKCE
- RFC 8628 — OAuth 2.0 Device Authorization Grant (QR + polling)
- OpenID Connect CIBA Core 1.0 — decoupled auth, poll/ping/push modes
- RFC 9700 — OAuth 2.0 Security Best Current Practice
- RFC 6265bis — HTTP cookies (`__Host-`, `SameSite`, `HttpOnly`, `Secure`)
- OWASP Session Management Cheat Sheet; OWASP ASVS v4 §V3 (Session Management)
- nginx `ngx_http_auth_request_module`; Caddy `forward_auth`; oauth2-proxy (`/oauth2/*`, `X-Auth-Request-*`)
- gematik: OpenID Federation (sectoral IDPs), IDP-Dienst + gematik Authenticator (`authenticator://` deep link)
