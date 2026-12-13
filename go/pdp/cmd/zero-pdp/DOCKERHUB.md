# zero-pdp

> **Frozen:** the development of zero-pdp has ended. This image is a prototype, gets no features or fixes, and
> is not to be deployed.

The authorization server (Policy Decision Point) of the [gematik Zero Trust Lab](https://github.com/gematik/zero-lab).
It runs the OAuth 2.0 authorization-code flow against the configured IdPs (direct OIDC, gematik
OpenID Federation / OIDF, or the gematik IDP-Dienst / idpd), authenticates as a confidential client, and
issues **DPoP-bound** access tokens (RFC 9449) plus refresh + introspection (RFC 7662) for protected
resources. It is what the pep gateway acts as a client of.

`scratch` image, structured logs. Pairs with a Postgres kv store (sessions + nonces) or runs in-memory.

## Run

```sh
docker run -p 8011:8011 \
  -e DATABASE_URL='postgres://user:pass@db:5432/zero' -e DATABASE_PLAINTEXT_ACCEPTED=true \
  -e DATABASE_NO_SYNC_STANDBY_ACCEPTED=true \
  -e PDP_STORE_KEY_PATH=/etc/pdp/store.key \
  -v "$PWD/config:/etc/pdp:ro" \
  spilikin/zero-pdp:latest start
```

- Mount your config dir at **`/etc/pdp`** (the WORKDIR): `pdp.yaml` (domain config), `openid-providers.yaml`
  (the IdPs — shared flat format with pep), and the signing key (`sign.jwk`, referenced by `sign_jwk_path`; required).
- With `DATABASE_URL`, the store's key file is required, the same on all replicas:
  `printf 'k1 %s\n' "$(openssl rand -base64 32)" > config/store.key`.
- **Airgapped / test:** set `-e PDP_NON_PROD=true` and a `mock_idp` block in `pdp.yaml` — the PDP then issues a
  canned identity with no external OpenID Provider.
- Secrets are mounted files referenced by `*_PATH`, never baked in.

Full reference: [CONFIG.md](https://github.com/gematik/zero-lab/blob/main/go/pdp/cmd/zero-pdp/CONFIG.md).

| Var | For | Default |
| --- | --- | --- |
| `PDP_CONFIG_FILE` | the domain config file | `pdp.yaml` |
| `PDP_OPENID_PROVIDERS_PATH` | the IdPs file | `openid-providers.yaml` |
| `PDP_OIDF_DEV_API_KEY` | key of gematik's development federation, sent only to `*.dev.gematik.solutions` | — |
| `PDP_NON_PROD` | `true` → NonProdMode (mock IdP) | `false` |
| `DATABASE_URL` | Postgres kv store; needs `PDP_STORE_KEY_PATH` | in-memory |
| `DATABASE_NO_SYNC_STANDBY_ACCEPTED` | `true` accepts a database without a synchronous standby (servers.md rule 13) | refused |
| `PDP_STORE_KEY_PATH` | key file sealing the kv store and the nonces | required with `DATABASE_URL` |

## Tags

- `latest` — most recent build
- `X.Y.Z` — pinned, matching the `go/pdp/vX.Y.Z` source tag

## Source

https://github.com/gematik/zero-lab
