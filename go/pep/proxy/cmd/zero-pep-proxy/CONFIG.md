# zero-pep-proxy — configuration

pep is configured from two sources:

- `openid-providers.yaml` holds the identity providers (who can log in).
- Environment variables hold everything else — the server, the session/persistence secrets, and the
  single-provider shortcuts (how the gateway runs and where its state lives).

The providers file holds only providers; it does not contain `PEP_PUBLIC_URL`, cookies, the session key,
`PEP_DATABASE_URL`, etc.

Every outbound request, to the providers, the federation, the IDP-Dienst's trust material and the PDP
(`PEP_BACKEND=pdp`), is verified under the `web` profile of
[`spec/pki-validation`](../../../../../spec/pki-validation/README.md) against the system's roots (the image's
`ca-certificates`); there is no setting that turns it off.

## 1. `openid-providers.yaml` — the providers

Loaded from `PEP_OPENID_PROVIDERS_PATH` (default `./openid-providers.yaml`). It is flat — the three provider
kinds at the top level, each reusing that provider's own package config type. An unknown key stops the start. The same format is what pdp
references by path, so the two stay in sync:

```yaml
oidc:   [ <openid.Config>, … ]      # several direct OIDC providers
idpd:   [ <idpd.ClientConfig>, … ]      # several gematik IDP-Dienst clients
oidf:   <oidf.FileConfig>               # one OIDF relying party (brings its federation IdPs)
```

- Full example: [`openid-providers.example.yaml`](openid-providers.example.yaml).
- `${VAR}` placeholders expand from the environment (keep secrets in a `.env` / mounted file).
- The OIDF keys are PEM files named by `key_pem_path` (an EC P-256 key, SEC 1 or PKCS #8) and, for `client_key`,
  `cert_pem_path`; zero-pep-proxy reads them, the configuration holds no key. Relative paths resolve against the
  providers file's own directory — not the process working directory, and not `-w`.
- `PEP_OIDF_DEV_API_KEY` is the key of gematik's development federation (`*.dev.gematik.solutions`),
  which zero-pep-proxy hands to the OIDF relying party. It is a value rather than a file because it opens
  only that environment ([naming and configuration](../../../../../docs/conventions/naming-and-config.md)).
  A federation master in that environment without the key stops the start.

## 2. Environment variables (everything that is not a provider)

### Config selection

| Var / Flag | Purpose | Default |
| --- | --- | --- |
| `PEP_OPENID_PROVIDERS_PATH` | the providers file. When set it must exist; the default is optional | `./openid-providers.yaml` |
| `-w <dir>` | working dir: `chdir` (does **not** move the providers file's base path) | — |

Provider source: the providers file when it exists, else the **single-provider env shortcuts** below (so dev
needs no file). The file and the shortcuts are mutually exclusive (the file wins).

### Server / runtime

| Var | Purpose | Default |
| --- | --- | --- |
| `PEP_LISTEN_URL` | the listener, its scheme the mode (servers.md rule 29): `http://0.0.0.0:4180` behind an edge in another pod (with `PEP_LISTEN_PLAINTEXT_ACCEPTED=true`), `https://0.0.0.0:4180` with the server's own certificate, `http://127.0.0.1:4180` behind an edge in the same pod. A host name is refused: the URL binds an address; the public name is `PEP_PUBLIC_URL`'s. Replaces `PEP_ADDR`, which is refused at start | required |
| `PEP_LISTEN_PLAINTEXT_ACCEPTED` | `true`: the operator accepts plaintext on an address outside the pod and protects the connection itself (a NetworkPolicy that admits only the edge, a mesh). Any other value is refused; not needed and refused on loopback | unset |
| `PEP_LISTEN_TLS_CERT_PATH`, `PEP_LISTEN_TLS_KEY_PATH` | the certificate chain and key of an `https://` listener, PEM, read at start; a pair that does not match or a certificate not valid now stops the start | — |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | the forward proxy of outbound requests to the internet (OpenID providers, the federation, TSL, OCSP): https goes through it by CONNECT, so TLS ends at the origin; a TLS-intercepting proxy is not supported. A proxy URL with user information is refused at start. The proxy in effect is logged at start | direct |
| `PEP_EGRESS_PROXY_CREDENTIALS_PATH` | file with the proxy's `user:password`, sent as Basic Proxy-Authorization; refused without a proxy | — |
| `PEP_EGRESS_OCSP_TIMEOUT`, `PEP_EGRESS_CRL_TIMEOUT` | how long one handshake of an outbound connection waits for the server's OCSP responders and its CRL, each its own share, as a duration such as `3s`, at most `30s`; together they stay below the request timeout (30 s). Logged at start. A server whose status neither gives is accepted and logged at Warn with `revocation_unavailable` | `3s`, `5s` |
| `PEP_LISTEN_TLS_CA_PATH`, `PEP_LISTEN_TLS_PEER_NAME` | mutual TLS, both or neither: the CA bundle clients chain to, and the comma-separated identities (DNS names or URIs such as SPIFFE IDs) admitted | — |
| `PEP_PUBLIC_URL` | public origin the browser reaches pep at (the Caddy/ingress front, not pep directly) | `http://127.0.0.1:4180` |
| `PEP_HOSTS` | more names requests may be sent to, comma-separated, for a proxy in front that sends another Host; a request for any other name is answered 421 | the host of PEP_PUBLIC_URL |
| `PEP_COOKIE_NAME` | session cookie name | `ZERO-PEP-SID` |
| `PEP_INSECURE_COOKIE` | `"true"` drops the `__Host-` prefix + `Secure` for dev; the proxy refuses to start with it unless `PEP_PUBLIC_URL` is `http` on `localhost` or `127.0.0.1`. The cookie is **secure by default** | `false` |
| `PEP_TEMPLATE_DIR` | replace the embedded UI templates from this directory; it must hold every page (authenticator, complete, error, qr, sign_in, sign_out, signed_out `.html`), or the start fails | embedded |
| `DEBUG` | any non-empty value → debug logging | off |

### Session & persistence (secrets are files, never values)

| Var | Purpose | Default |
| --- | --- | --- |
| `PEP_DATABASE_URL` | Postgres address for the session store, `postgres://host:port/database`, without user or password (a URL with either stops the start) (durable + shared across replicas) and the session revocations, which zaddy reads from the same database (its `revocations_database_url`). Requires `PEP_SESSION_STORE_KEY_PATH`. Unset → in-memory, for a single replica (dev; lost on restart, not shared). A replica that cannot read the stored revocations for 90 s refuses session snapshots it cannot tell are live | in-memory |
| `PEP_DATABASE_USER` | the database user. Required with `PEP_DATABASE_URL` | — |
| `PEP_DATABASE_PASSWORD_PATH` | file holding the database user's password; a trailing newline is not part of it. Required with `PEP_DATABASE_URL` | — |
| `PEP_DATABASE_TLS_CA_PATH` | CA bundle the database's certificate is verified under, instead of the system's roots. The connection to the database is TLS with the certificate verified for the host of `PEP_DATABASE_URL`; the URL names no `sslmode` (servers.md rule 29). | system roots |
| `PEP_DATABASE_PLAINTEXT_ACCEPTED` | `true`: the operator accepts a connection to the database without TLS, which the deployment protects. Any other value stops the start; unset, a database without TLS is refused. Not beside `PEP_DATABASE_TLS_CA_PATH`. | unset |
| `PEP_DATABASE_MIGRATE` | `true`: the server applies the session store's schema steps itself at start, and its database user then needs the right to change the schema (servers.md rule 22). Unset, the server applies none and does not start on a database whose schema lacks a step it needs; the steps are applied before a rollout by `zero-pep-proxy migrate` (and `zero-pep-proxy migrate contract` once no older replica is left), run with the same variables but a `PEP_DATABASE_USER` (and its password file) that may change the schema. | unset |
| `PEP_DATABASE_NO_SYNC_STANDBY_ACCEPTED` | `true`: the operator accepts a database without a synchronous standby (servers.md rule 13): a single node, or a service that replicates synchronously below the database. A failover to an asynchronous standby may lose confirmed writes. Any other value stops the start; unset, the server does not start on a database whose `synchronous_standby_names` is empty. | unset |
| `PEP_SESSION_STORE_KEY_PATH` | key file sealing everything in the kv store, the same on all replicas. **Required with `PEP_DATABASE_URL`**: pep refuses to start without it, and nothing makes a key at start | — |
| `PEP_SESSION_KEY_PATH` | file with a base64 256-bit key → enables the `/oauth2/auth` snapshot fast path (local decrypt, no DB per request). Unset → per-request DB validation | off |
| `PEP_SESSION_PREVIOUS_KEY_PATH` | optional second key file for rotation overlap | — |
| `PEP_SESSION_TTL` | session lifetime when the fast path is on (Go duration) | `8h` |

Keys are read from **files** (`*_PATH`), never from env values and never stored in the DB. See
[`../../docs/stateless-session-validation.md`](../../docs/stateless-session-validation.md) and
[`../../docs/at-rest-encryption.md`](../../docs/at-rest-encryption.md), which has the rotation order and what to do on
the upgrade to sealed records: sessions end once, and an operator should clear the old rows of the `kv` table.

Make the store's key file with:

```sh
printf 'k1 %s\n' "$(openssl rand -base64 32)" > store.key
```

Expired rows leave the table every 10 minutes. A DPoP proof replay is judged by the verifier in the process that checks
the proof; zero-pep-proxy checks none, it only signs them.

### Single-provider shortcuts (the alternative to the providers file)

Used **only when no config file is given**, to configure one provider of each type from env. For several
providers, use openid-providers.yaml.

| Var | Provider | Notes |
| --- | --- | --- |
| `PEP_OIDC_ISSUER` | OIDC | enables a direct OIDC provider |
| `PEP_OIDC_CLIENT_ID` / `_CLIENT_SECRET` / `_SCOPES` / `_NAME` / `_LOGO_URI` / `_ACCEPTABLE_SKEW` | OIDC | client + chooser options; scopes space-separated; skew a Go duration (default 1m) |
| `PEP_OIDF_RP_CONFIG_PATH` | OIDF | path to the relying-party config (YAML) → enables federation login |
| `PEP_OIDF_DEV_API_KEY` | OIDF | key of gematik's development federation, sent only to `*.dev.gematik.solutions`; unset elsewhere |
| `PEP_IDPD_CLIENT_ID` | idpd | enables the gematik IDP-Dienst (always Authenticator deep-link flow) |
| `PEP_IDPD_ENV` | idpd | `test` \| `ref` \| `prod` (or `PEP_IDPD_BASE_URL` to override) |
| `PEP_IDPD_TRUST_FETCH` | idpd | `"true"` downloads the trust material from gematik's hosts at start and hourly, for a standalone image: needs outbound access to the environment's `download*.tsl.ti-dienste.de` and `download*.crl.ti-dienste.de`. Exactly one of this and the next is **required**; a client without either does not start |
| `PEP_IDPD_TRUST_BUNDLE_PATH` | idpd | the file `ti pki trust export` writes, refreshed at least daily, for a site that cannot fetch for itself |
| `PEP_IDPD_REDIRECT_URI` | idpd | redirect the client sends (default `<public>/oauth2/callback`) |
| `PEP_IDPD_REDIRECT_SCOPES` / `_NAME` / `_LOGO_URI` / `_USER_AGENT` | idpd | scopes + chooser/UA options |

---

## Standalone gateway (reverse-proxy mode)

By default pep runs in forward_auth mode (behind Caddy). Configure routes to make pep **gate and
reverse-proxy** upstreams itself — an oauth2-proxy-style gateway, no Caddy needed. Gating runs as a
`pep.Enforcer` chain (`session_cookie` + optional `scope`); each route injects the user identity or a
DPoP-bound access token. With a PDP, run `zero-pdp` + `zero-pep-proxy` (gateway mode) as two services.

| Var | Purpose |
| --- | --- |
| `PEP_ROUTES_PATH` | path to a routes YAML (authoritative when set) |
| `PEP_API_UPSTREAM` | shortcut → `{ /api, inject: dpop, gate: session, strip }` |
| `PEP_WEBAPP_UPSTREAM` | shortcut → `{ /, inject: identity, gate: snapshot }` |

An `https` upstream's certificate is verified under the `web` profile of spec/pki-validation (the
system's roots plus gematik's key, hash and revocation rules), as every other outbound call of pep.
An `http` upstream is meant for a service beside pep in the same pod or network: it has no TLS.

A `routes.yaml`:

```yaml
routes:
  - path_prefix: /api          # longest-prefix wins; /oauth2/* always wins
    upstream: http://resource-server:8080
    inject: dpop               # Authorization: DPoP <token> + a fresh proof
    gate: session              # stateful kv lookup (required for dpop)
    strip_prefix: true         # /api/x → upstream /x
  - path_prefix: /
    upstream: http://webapp:8080
    inject: identity           # X-Auth-Request-* headers (incl. base64url-JSON)
    gate: snapshot             # stateless session cookie (needs PEP_SESSION_KEY_PATH)
    scope: protected           # optional: also require this scope claim
```

- `gate`: `none` (passthrough) · `snapshot` (stateless cookie, default for identity routes) · `session`
  (stateful kv). `gate: snapshot` requires the snapshot fast path (`PEP_SESSION_KEY_PATH`).
- `inject`: `none` · `identity` · `dpop`. `dpop` requires `gate: session` **and** the PDP backend (validated
  at startup).
- Unauthenticated requests: browsers (`Accept: text/html`) → `302 /oauth2/sign_in`; APIs → `401` JSON.

---

## Docker image

Built + published via the justfile (Docker Hub, version from the `go/pep/v*` tag):

```sh
just docker-build pep    # spilikin/zero-pep-proxy:<modver> + :latest
just docker-push pep     # build + push both tags
```

`scratch` image, runs as non-root (uid 65532). The version is stamped
into the binary (`pep.Version`) and logged at startup. Mount secrets (session key, OIDF keys) as files and
pass `PEP_DATABASE_URL` with `PEP_SESSION_STORE_KEY_PATH`; see [`e2e/README.md`](../../e2e/README.md) for a runnable stack.
