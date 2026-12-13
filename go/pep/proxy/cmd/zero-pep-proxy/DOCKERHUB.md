# zero-pep-proxy

An oauth2-proxy-style authentication gateway for the [gematik Zero Trust Lab](https://github.com/gematik/zero-lab).
It runs the login (direct OIDC, gematik OpenID Federation / OIDF, or the gematik IDP-Dienst / idpd), keeps
tokens server-side (token-mediating BFF — tokens never reach the browser), and gates upstream traffic via the
standard `/oauth2/*` + `/oauth2/auth` forward_auth contract — behind Caddy, ingress-nginx (`auth-url`), or
Traefik ForwardAuth.

`scratch` image, non-root (uid 65532), structured logs. Optional encrypted session-snapshot fast path:
`/oauth2/auth` validates locally with no DB read per request, with instant fleet-wide revocation over Postgres
`LISTEN/NOTIFY`.

## Run

Simplest — in-memory sessions, one OIDC provider, no database:

```sh
docker run -p 4180:4180 \
  -e PEP_PUBLIC_URL=https://your.host \
  -e PEP_OIDC_ISSUER=https://accounts.google.com \
  -e PEP_OIDC_CLIENT_ID=... -e PEP_OIDC_CLIENT_SECRET=... \
  spilikin/zero-pep-proxy:latest
```

For several providers, mount the configuration at `/etc/zero-pep-proxy`, the working directory, with
`openid-providers.yaml` (`oidc:` / `idpd:` / `oidf:`). Its keys are secrets and are mounted apart, one
directory per secret under `/run/secrets/zero-pep-proxy/`, and named there by absolute path.

## Configuration

All via environment; secrets are mounted files referenced by a `*_PATH`, never baked in or passed as values.
Full reference: [CONFIG.md](https://github.com/gematik/zero-lab/blob/main/go/pep/proxy/cmd/zero-pep-proxy/CONFIG.md).

| Var | For | Default |
| --- | --- | --- |
| PEP_PUBLIC_URL | public origin the browser uses (the front) | http://127.0.0.1:4180 |
| PEP_HOSTS | more names requests may be sent to, comma-separated, for a proxy in front that sends another Host; a request for any other name is answered 421 | the host of PEP_PUBLIC_URL |
| PEP_LISTEN_URL | the listener, its scheme the mode: `http://0.0.0.0:4180` with `PEP_LISTEN_PLAINTEXT_ACCEPTED=true` behind an edge, `https://…` with `PEP_LISTEN_TLS_CERT_PATH` and `PEP_LISTEN_TLS_KEY_PATH`, `http://127.0.0.1:4180` in the pod; replaces PEP_ADDR | required |
| PEP_INSECURE_COOKIE | `"true"` drops `__Host-`/Secure for dev, refused at start unless PEP_PUBLIC_URL is `http` on `localhost` or `127.0.0.1`; secure by default | false |
| PEP_OIDC_ISSUER (+ _CLIENT_ID/_CLIENT_SECRET) | one OIDC provider | — |
| PEP_OIDF_RP_CONFIG_PATH | a gematik OIDF relying party | — |
| PEP_IDPD_CLIENT_ID | a gematik IDP-Dienst client | — |
| PEP_OPENID_PROVIDERS_PATH | several providers (a YAML file) | ./openid-providers.yaml |
| PEP_DATABASE_URL | durable, shared sessions (Postgres): the address alone, `postgres://host:port/database`; needs PEP_SESSION_STORE_KEY_PATH | in-memory |
| PEP_DATABASE_USER | the database user | required with PEP_DATABASE_URL |
| PEP_DATABASE_PASSWORD_PATH | file holding its password | required with PEP_DATABASE_URL |
| PEP_DATABASE_TLS_CA_PATH | CA bundle for the database's certificate; the connection is TLS, verified | system roots |
| PEP_DATABASE_PLAINTEXT_ACCEPTED | `true` accepts a database without TLS (servers.md rule 29) | refused |
| PEP_DATABASE_MIGRATE | `true` lets the server apply the store's schema; otherwise run `zero-pep-proxy migrate` before the rollout | unset |
| PEP_DATABASE_NO_SYNC_STANDBY_ACCEPTED | `true` accepts a database without a synchronous standby (servers.md rule 13) | refused |
| PEP_SESSION_STORE_KEY_PATH | key file sealing the kv store: `printf 'k1 %s\n' "$(openssl rand -base64 32)"` | required with PEP_DATABASE_URL |
| PEP_SESSION_KEY_PATH | session-snapshot fast path (no DB per request) | off |
| PEP_SESSION_TTL | session lifetime with the fast path | 8h |

## Tags

- `latest` — most recent build
- `X.Y.Z` — pinned, matching the `go/pep/vX.Y.Z` source tag

## Source

https://github.com/gematik/zero-lab
