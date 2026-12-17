# pep proxy — HITL / e2e harness

The automated end-to-end test is `TestEndToEnd_…` in `../cmd/zero-pep-proxy/e2e_test.go` and runs with the module's
tests: each kind of login, behind an edge and as the gateway. This stack is for a login at a real provider.

A local stack for running the pep oauth2-proxy end to end: OIDC / OIDF / idpd login, forward_auth gating,
the snapshot fast path, and revocation. Caddy and the upstream run in compose; the proxy runs on the host so
it can read local secrets and you can iterate with `go run`.

Run every command from this directory (`cd go/pep/proxy/e2e` from the repository root): the compose file and the
`go run` paths are relative to it.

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
PEP_ACCESS_PATH=/tmp/pep-access.yaml \
  go run ../cmd/zero-pep-proxy
```

`/tmp/pep-access.yaml` says who may enter; for every account of the provider above:

```yaml
access:
  everybody:
    - {kind: oidc, issuer: "https://accounts.google.com", any: true}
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
| PEP_ACCESS_PATH           | who may enter                                | ./access.yaml          |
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
