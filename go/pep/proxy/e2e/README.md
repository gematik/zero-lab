# pep proxy — HITL / e2e harness

A local stack for running the pep oauth2-proxy end to end: OIDC / OIDF / idpd login, forward_auth gating,
the snapshot fast path, and revocation. Caddy and the upstream run in compose; the proxy runs on the host so
it can read local secrets and you can iterate with `go run`.

## Setups

Three setups. Run every command from this directory (`cd go/pep/proxy/e2e` from the repository root):
the compose files, `pdp-config/`, `zaddy-config/` and the `go run` paths are relative to it. **Run one setup
at a time**: each serves the browser on port 8080.

| Setup | Compose | Port 8080 | Login |
|---|---|---|---|
| [Forward auth](#run-simplest--in-memory-one-oidc-provider-no-database) | `docker-compose.yaml` | Caddy in compose, pep on :4180 | a real OIDC / OIDF / idpd provider |
| [PDP backend, DPoP](#pdp-backend-s4--airgapped-dpop-end-to-end) | `docker-compose.pdp.yaml` | pep on the host | mock OpenID Provider in the PDP, no network |
| [Standalone gateway](#standalone-gateway-s5--pep-gates--reverse-proxies-no-caddy) | `docker-compose.pdp.yaml` | pep on the host | as above |

Switching setups, stop the other one first, or pep fails with `bind: address already in use`:

```sh
docker compose -f docker-compose.yaml down        # forward auth (Caddy holds :8080)
docker compose -f docker-compose.pdp.yaml down    # PDP + zaddy
```

## Ports

One front port — point your browser or rathole tunnel at it; the rest is internal or for the host proxy.

| Service       | Port | Used by                            |
| ------------- | ---- | ---------------------------------- |
| Caddy (front) | 8080 | browser / rathole                  |
| pep (host)    | 4180 | Caddy, via host.docker.internal    |
| metsubushi    | 8080 | Caddy, internal upstream           |
| Postgres      | 5432 | pep, via PEP_DATABASE_URL (optional)   |

## Run (simplest — in-memory, one OIDC provider, no database)

```sh
docker compose -f docker-compose.yaml up --build -d

PEP_LISTEN_URL=http://0.0.0.0:4180 PEP_LISTEN_PLAINTEXT_ACCEPTED=true \
PEP_PUBLIC_URL=http://localhost:8080 PEP_INSECURE_COOKIE=true \
PEP_OIDC_ISSUER=https://accounts.google.com \
PEP_OIDC_CLIENT_ID=... PEP_OIDC_CLIENT_SECRET=... \
  go run ../cmd/zero-pep-proxy
```

Open http://localhost:8080/ and log in; register `http://localhost:8080/oauth2/callback` at the provider.
`PEP_INSECURE_COOKIE=true` is required only here: the session cookie is `__Host-`/Secure by default, which
`http://localhost` can't carry — drop it behind HTTPS. Sessions are in memory (lost on restart) and
`/oauth2/auth` reads them per request — the database and the snapshot fast path are off until you set the
vars below.

## Config

All via environment; full reference in [`../cmd/zero-pep-proxy/CONFIG.md`](../cmd/zero-pep-proxy/CONFIG.md).

| Var                       | For                                          | Default                |
| ------------------------- | -------------------------------------------- | ---------------------- |
| PEP_PUBLIC_URL            | origin the browser uses (front / tunnel host)| http://127.0.0.1:4180  |
| PEP_OIDC_ISSUER (+ _CLIENT_ID/_CLIENT_SECRET) | one OIDC provider           | —                      |
| PEP_OIDF_RP_CONFIG_PATH   | a gematik OIDF relying party                 | —                      |
| PEP_IDPD_CLIENT_ID      | a gematik IDP-Dienst client                  | —                      |
| PEP_OPENID_PROVIDERS_PATH | several providers (openid-providers.yaml)    | ./openid-providers.yaml|
| PEP_DATABASE_URL              | durable + shared sessions (Postgres); needs PEP_SESSION_STORE_KEY_PATH | in-memory |
| PEP_SESSION_STORE_KEY_PATH | key file sealing the kv store               | required with PEP_DATABASE_URL |
| PEP_SESSION_KEY_PATH      | snapshot fast path (no DB read per request)  | off                    |
| PEP_INSECURE_COOKIE       | drop `__Host-`/Secure for `http://localhost` (secure by default) | secure      |

## Variations

- OIDF (needs a public host): point rathole at :8080 and add `PEP_PUBLIC_URL=https://<rathole-host>`,
  `PEP_OIDF_RP_CONFIG_PATH=...` (drop `PEP_INSECURE_COOKIE` — the default secure cookie is what you want over HTTPS).
- Durable sessions + snapshot fast path: add `PEP_DATABASE_URL=postgres://127.0.0.1:5432/zero`, `PEP_DATABASE_USER=zero` and a password file (`printf zero > /tmp/pep-db.password`, `PEP_DATABASE_PASSWORD_PATH=/tmp/pep-db.password`) and, for this database without TLS, `PEP_DATABASE_PLAINTEXT_ACCEPTED=true`, for a single node `PEP_DATABASE_NO_SYNC_STANDBY_ACCEPTED=true`, and `PEP_DATABASE_MIGRATE=true` so that the proxy applies the store's schema itself (a deployment runs `zero-pep-proxy migrate` before the rollout instead)
  with a store key (`printf 'k1 %s\n' "$(openssl rand -base64 32)" > /tmp/pep-store.key`,
  `PEP_SESSION_STORE_KEY_PATH=/tmp/pep-store.key`), generate a snapshot key
  (`openssl rand -base64 32 > /tmp/pep-session.key`), and set `PEP_SESSION_KEY_PATH=/tmp/pep-session.key`.
- Several providers: set `PEP_OPENID_PROVIDERS_PATH` (see `../cmd/zero-pep-proxy/openid-providers.example.yaml`).
- Containerized OIDC demo (pep in a container, no host go-run): `../cmd/zero-pep-proxy/docker-compose.yaml`.

## Two-replica revocation check

With `PEP_DATABASE_URL`, `PEP_SESSION_STORE_KEY_PATH` and `PEP_SESSION_KEY_PATH` set, run a second proxy on
`PEP_LISTEN_URL=http://0.0.0.0:4181` (with `PEP_LISTEN_PLAINTEXT_ACCEPTED=true`) against the same DB and keys. A logout on one replica is honored on the other instantly (Postgres LISTEN/NOTIFY), and a freshly
started replica loads revocations from the durable `pep:revoked` set. See
[`../docs/stateless-session-validation.md`](../docs/stateless-session-validation.md).

## PDP backend (S4) — airgapped, DPoP end to end

pep as a confidential client of the PDP ([`../docs/pdp-backend.md`](../docs/pdp-backend.md)): login via a
co-hosted mock OpenID Provider (no external IdP), then a DPoP-bound `/api` call that a `zaddy` resource server
**verifies**. The mock OP is compiled into the PDP image only with `-tags mockidp` (the compose sets the
`GO_TAGS` build arg); production builds exclude it entirely, and the authorization-server flow has no mock
branches — the mock registers as an ordinary provider at `<issuer>/mock-idp` and runs the real op-callback
login path (a login page → `/op-callback` → code exchange → id_token validation). The two backend services
run in compose; pep runs on the host so the PDP issuer URL (`http://localhost:8011`) is the same for the
browser redirect and pep's backend calls.

zaddy checks each DPoP proof's `htu` against `public_origin http://localhost:8010` in
`zaddy-config/Caddyfile`, the address pep reaches it at (`PEP_API_UPSTREAM`).

```sh
# 0) port 8080 must be free: the forward-auth setup's Caddy holds it
docker compose -f docker-compose.yaml down

# 1) PDP (image built with -tags mockidp → co-hosted mock OP) + zaddy (enforce_policy authorization_dpop)
docker compose -f docker-compose.pdp.yaml up --build -d

# 2) pep on the host, PDP backend
PEP_BACKEND=pdp PEP_AS_ISSUER=http://localhost:8011 PEP_CLIENT_ID=pep-client \
PEP_CLIENT_SIGNING_KEY_PATH=pdp-config/pep-client.jwk \
PEP_PUBLIC_URL=http://localhost:8080 PEP_LISTEN_URL=http://127.0.0.1:8080 PEP_INSECURE_COOKIE=true \
PEP_SCOPES=protected PEP_API_UPSTREAM=http://localhost:8010 \
  go run ../cmd/zero-pep-proxy
```

Drive it in a **browser** at `http://localhost:8080/oauth2/start`: you're redirected to the **Mock IdP login
page**; click **Sign in** to complete login (the mock runs the real op-callback path). Then:

- `GET http://localhost:8080/oauth2/userinfo` → the identity from the signed id_token
- `GET http://localhost:8080/api/protected-dpop` → `200`, zaddy-verified DPoP-bound token
- `GET http://localhost:8010/protected-dpop` (no token) → `401` with `WWW-Authenticate: DPoP algs="ES256"` and
  no body (RFC 9449 Figure 15)

The `/api` call shows the whole chain: pep exchanges the code at `/token` with `private_key_jwt` + a DPoP
proof (so the AS issues a `cnf.jkt`-bound token), then injects `Authorization: DPoP <token>` + a fresh proof
bound to the upstream request; zaddy verifies token + proof + scope. No external network.

`pdp-config/` and `zaddy-config/` carry **non-production test keys** for this harness only.

## Standalone gateway (S5) — pep gates + reverse-proxies, no Caddy

Gateway mode (`PEP_ROUTES_PATH`, or the `PEP_WEBAPP_UPSTREAM` / `PEP_API_UPSTREAM` shortcuts) makes pep gate
and reverse-proxy upstreams itself. Reusing the PDP backend services:

```sh
# 1) PDP (mockidp) + zaddy, as above (already running if you come from the PDP backend setup; stop that
#    setup's pep first, it holds :8080)
docker compose -f docker-compose.pdp.yaml up --build -d

# 2) a webapp upstream on the host (any app; metsubushi here)
PORT=8082 metsubushi &

# 3) pep standalone, gateway mode, PDP backend
PEP_BACKEND=pdp PEP_AS_ISSUER=http://localhost:8011 PEP_CLIENT_ID=pep-client \
PEP_CLIENT_SIGNING_KEY_PATH=pdp-config/pep-client.jwk \
PEP_PUBLIC_URL=http://localhost:8080 PEP_LISTEN_URL=http://127.0.0.1:8080 PEP_INSECURE_COOKIE=true PEP_SCOPES=protected \
PEP_SESSION_KEY_PATH=/tmp/pep-snap.key \
PEP_WEBAPP_UPSTREAM=http://localhost:8082 PEP_API_UPSTREAM=http://localhost:8010 \
  go run ../cmd/zero-pep-proxy
```

`PEP_WEBAPP_UPSTREAM` mounts `/` (identity, snapshot gate — hence `PEP_SESSION_KEY_PATH`); `PEP_API_UPSTREAM`
mounts `/api` (DPoP, stateful gate). In a browser at `http://localhost:8080/`: unauthenticated → mock-IdP
login; after login `/` renders the webapp with the injected `X-Auth-Request-*` identity, and `GET
/api/protected-dpop` returns a zaddy-verified DPoP-bound token. `curl http://localhost:8080/api/...` (no
`Accept: text/html`) → `401` JSON.
