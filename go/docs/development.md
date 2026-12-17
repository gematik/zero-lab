# Development & Release Guide

This guide covers day-to-day local development against the Go workspace and how to cut
tagged, reproducible builds. All commands are run from the `go/` directory, where the
`go.work` workspace and the `Justfile` live.

## Versioning model in one minute

**Every module — library and command — is versioned solely by its own git tag**
`go/<module>/vX.Y.Z`, bumped only when that module changes. There is no shared version and
no version variables: an unchanged module keeps its tag, and nothing is "ahead of" or
"behind" anything else. The number just reflects that module's own history.

- **Local development** uses the tracked `go.work` workspace: every in-repo module resolves
  from local source, so a library edit is used immediately by every command — no tags, no
  `go.mod` edits.
- **`go install <cmd>@vX.Y.Z`** reports its version automatically — Go embeds the module
  version in the build info, and each command's `ResolveVersion()` reads it (no ldflags
  needed).
- **Local / Docker builds** stamp the version from `git describe` (the `_modver` helper):
  exactly on a tag → `0.20.2`; a few commits past it → `0.20.2-3-gdeadbeef`; never tagged
  → `dev`.
- **`zero-caddy`** combines its version with the upstream Caddy version as SemVer build
  metadata, e.g. `zero-caddy 0.20.2+caddy2.11.7`.

Inspect and manage versions:

```console
just versions     # latest tag per module
just changed      # modules with commits since their last tag (candidates to bump)
just tag <mod> <ver>   # e.g. just tag brainpool 0.3.1  -> tags go/brainpool/v0.3.1
```

## Part A — Local development (workspace)

```console
git clone https://github.com/gematik/zero-lab.git
cd zero-lab/go                       # go.work lives here

# Edit a library (e.g. brainpool, oauth, …)
$EDITOR brainpool/parser.go

# Build / test / run — the change is already in effect via go.work
go build ./...
(cd brainpool && go test ./...)
go run ./pdp/cmd/zero-pdp version

# Build a stamped binary locally (version from the module's git tag)
go build -o dist/ ./epa/cmd/zero-epa ./pdp/cmd/zero-pdp   # commands into ./dist/
```

Confirm the workspace is wiring local source:

```console
(cd pdp && go list -m -f '{{.Path}} => {{.Dir}}' github.com/gematik/zero-lab/go/brainpool)
# => …/zero-lab/go/brainpool   (a local directory = go.work resolving it locally)
```

## Module status

Rust is the maintained core of zero-lab (`../rust`; `backlog/docs/doc-1` at the repository root
has the architecture). Go keeps the servers and relying parties, and the ePA client.

| Status | Modules | Notes |
| --- | --- | --- |
| Active | `pdp`, `pep`, `pep/proxy`, `zaddy`, `kv`, `nonce`, `dpop`, `openid`, `oidf`, `idpd`, `epa`, `metsubushi`, `tipki`, `bpx509`, `brainpool`, `pkcs12`, `hcsl` | `pkcs12` is held to the same specification as Rust's `ti-pkcs12` (`spec/pkcs12`); `idpd` serves the servers' relying-party role only; `epa` gets its SMC-B identity, the IDP-Dienst flow and the VAU certificate checks from the Rust `ti` (below) |
| Archived | `gempki` (`go/gempki/v0.23.1`), `ti` (`go/ti/v0.23.4`), `kon` (`go/kon/v0.21.4`), `asl` (`go/asl/v0.0.2`), `libzero` (`go/libzero/v0.1.0`) | removed from the workspace; the tag keeps each `go get`-able; `ti-pki`, the Rust `ti` and `ti-connector-client` replace the first three |

## Known compromises

| Compromise | Why | Remove when |
| --- | --- | --- |
| `go.yaml.in/yaml/v4` at a release candidate | the maintained YAML library, no dependencies of its own; maintainer's choice, decision-13 | v4.0.0 is released: move to it |

Archiving a module: tag its last version, remove it from `go.work` and this Justfile,
delete the directory (as commit 9b4054a did for `asl` and `libzero`).

### `epa` needs the Rust `ti`

`epa` runs the `ti` tool (`../rust/ti-cli`) as a subprocess for everything that needs
brainpool or the TI's protocols: `ti identity inspect|sign` for the SMC-B identity and
its signatures, `ti idpd authenticate` for the IDP-Dienst, `ti pki verify` and
`ti pki verify-signature` for the VAU's certificates and host keys. The private key never
enters the Go process.

- Install it: `cd ../rust && just install` (into `~/.cargo/bin`), or set `EPA_TI_BIN` to
  the binary. `zero-epa` checks `ti version` at start-up.
- The identity in `zero-epa.yaml`: `authn_p12_path` with `authn_p12_password_path` (a
  file holding the password; default `00`), or `authn_cert_path` + `authn_key_path`, or
  `authn_card` (+ `authn_connector`) for an SMC-B at the Konnektor. `vau_cert_verify:
  warn|enforce|off` (default `warn`) says what a bad verdict on the VAU's certificates
  does. `max_request_bytes` bounds a forwarded body (default: one 25 MiB document,
  base64-encoded, plus 1 MiB). `timeout` bounds a whole call to an Aktensystem, the
  answer included, and `connect_timeout` only making its TCP connection (default 3s, not
  longer than `timeout`), so that an Aktensystem that cannot be reached fails early.
  The top-level `hosts` lists the names with port that
  `zero-epa proxy` answers to in `Host` (default: `localhost`, `127.0.0.1` and `[::1]`
  at the listen port); behind a reverse proxy, name the public host there.
- `zero-epa proxy` and `zero-epa probe` verify the Aktensysteme' TLS under the `ti` profile
  (`tipki/titls`) over the TSL of each environment they use, which they download at start
  (`tipki/fetch`, from hosts verified under the `web` profile) and keep fresh. Without it
  they do not start, so they need a route to gematik's TSL hosts and the TI's OCSP
  responders; there is no unverified fallback.
- The Docker image downloads a released, statically linked `ti` from GitHub, pinned by its
  SHA-256 in the Dockerfile (`just docker-build epa`). Moving to a newer `ti` means changing
  the URL and the hash there.
- Tests: `go test ./epa/...` needs no `ti` (the unit tests use fakes); the env-guarded
  `just epa-connect-test` and `just epa-entitle-test` need it and skip when it is
  missing.

Keep modules tidy (no version changes):

```console
just tidy            # go mod tidy per module
just upgrade         # ONLY when deliberately bumping external deps to latest
```

## Gated tests

The suites that need a live system; they skip without their variables, so `go test
./...` and CI stay green. Before a module is tagged, every suite listed for it runs green
and the release PR records the runs; the rules are in
[testing](../../docs/design/testing.md#env-gated-tests-run-before-every-release).

| Suite | Run with | Needs | Proves | Required for |
|---|---|---|---|---|
| PDP end to end | `just pdp-e2e-serve` then `just pdp-e2e` | `ZERO_PDP_E2E_URL` (and the client variables in `docs/e2e.md`) | the authorization server over HTTP: metadata, JWKS, nonce, entity statement, OAuth error shapes, `client_credentials`, and the flows up to the IdP's pushed authorization request (`docs/e2e.md`) | `pdp`, `bff` |
| PDP HITL | `just pdp-e2e-hitl URL` | `ZERO_PDP_E2E_URL`, `ZERO_PDP_E2E_HITL=1`, a person | a full login with a real OpenID provider | `pdp` |
| idpd IDP certificates (HITL) | `just idpd-trust-test` | `IDPD_TRUST_BUNDLE_PATH`, a route to the reference IDP and its OCSP responder | both real IDP certificates pass `idpd-sig` with live OCSP (IDPV-005) | idpd |
| idpd trust download (HITL) | `just idpd-trust-fetch-test` | a route to gematik's TSL and CRL hosts, the reference IDP and its OCSP responder | the material downloads and verifies, and both real IDP certificates pass with live OCSP (IDPV-007) | idpd |
| idpd SMC-B | `just idpd-smcb-test` | `IDPD_*`, an SMC-B identity (`IDPD_SMCB_P12`), a route to gematik's hosts; `IDPD_TRUST_BUNDLE_PATH` replaces the download with a bundle from `ti pki trust export` | authentication at the gematik IDP-Dienst with an SMC-B | `idpd` |
| ePA connect | `just epa-connect-test` | `EPA_*`, the Rust `ti` (`EPA_TI_BIN`), an SMC-B identity, a route to gematik's TSL hosts | VAU, authorization, record status and consent at both providers, over TLS verified under the `ti` profile | `epa` |
| ePA entitlement | `just epa-entitle-test` | as ePA connect, plus `VSDM_HMAC_KEY` / `VSDM_HMAC_KID` | entitlement with a VSDM proof | `epa` |
| OpenID Federation | `just oidf-test` | `OIDF_FEDMASTER_URL` | entity statements and trust chains against a live federation master | `oidf`, `pep` |
| kv on Postgres | `just kv-postgres-test`; against a database of one's own: `TEST_DATABASE_URL=… go test ./kv/postgres` (a URL with `sslmode=disable` stands for the acceptance of plaintext), and `TEST_DATABASE_TLS_URL`, `TEST_DATABASE_TLS_DIR` for one with TLS | a Postgres database whose role may create databases and roles (the tests of the schema make their own) | the contract of a backend (`kv/kvtest`); the schema steps: applied once by many migrators, a database of before the steps adopted, `Open` with a role that may not change the schema, the version check, contract steps only when asked; a sealed store over it; the connection (rule 29): TLS with the certificate's CA and name verified, plaintext only when accepted, a client certificate | `kv`, `kv/postgres`, `pdp`, `pep`, `bff` |
| kv on MariaDB | `just kv-mariadb-test`; against a database of one's own: `TEST_MARIADB_DSN` (the address), `TEST_MARIADB_USER`, `TEST_MARIADB_PASSWORD`, `TEST_MARIADB_PLAINTEXT_ACCEPTED=true` for one without TLS, `TEST_MARIADB_TLS_DSN` and `TEST_MARIADB_TLS_DIR` for one with, and `TEST_MARIADB_GALERA_DSNS` for the nodes of a cluster | Docker | the contract of a backend (`kv/kvtest`) and the schema steps against the oldest and the newest maintained LTS release (10.11, 12.3); the same contract with every call through another writing node of a Galera cluster of three; a value written through one node found through another | `kv/mariadb` |
| kv with several pods | `just kv-e2e-test`; against databases of one's own: the variables of the two rows above, and `go test ./kv/postgres ./kv/mariadb -run Pods` | Docker | what a deployment of several replicas does to one database (the suites of `kv/kvtest` that take pods), on Postgres, MariaDB and through the writing nodes of a Galera cluster: pods as processes that start together on an empty database, with a migration job and without; a migration to the next release while the pods serve, with restarts, mixed releases, the contract step and the refusal after it; sealing in both classes; unsealed records of before; a change of keys by the guide's procedure with a keyring and a keychain; sealed events across it; revocations to followers in other pods, with restarts and beyond the retention; logins of one user through several pods | `kv`, `kv/postgres`, `kv/mariadb` |
| go/otlp against a collector | `just otlp-collector-test` | Docker | OpenTelemetry's collector (contrib, pinned by digest) receives a span, a log record with its `eventName` and a counter over OTLP/HTTP JSON and writes them to a file the test reads | `otlp` |
| go/hsm against the sidecar | `just hsm-sidecar-test` | SoftHSM2 (as `just hsm-sidecar-softhsm2` in `rust/`), the Rust toolchain | Wrap, Unwrap with associated data, a signer and the health against ti-hsm-pkcs11-sidecar of rust/ti-hsm-sidecar on a fresh software token, over its Unix socket, with key_ids of A_28831 | `hsm` |

## Part B — Tag & reproducible builds

`go install <cmd>@<tag>` and tag-pinned Docker builds run **outside** `go.work`, so a
command resolves its libraries from its `go.mod`. To make a tagged build pick up a library
change, repin with `just sync` before tagging. It requires each in-repo module at its latest tag when
the module is unchanged since that tag, otherwise at a pseudo-version above its latest tag (also above a
pre-release such as `v1.0.0-beta.1`), then runs `go mod tidy` outside the workspace so every
`go.sum` holds what those builds need.

```console
# 1. Land the library change (must be fetchable from the remote)
git add -A && git commit -m "brainpool: <change>"
git push origin <branch>

# 2. Repin in-repo requires to the branch tip so out-of-workspace builds pick it up
just sync                         # default: the current branch; or: just sync <ref>
git add -A && git commit -m "sync: pin in-repo deps to branch tip"
git push

# 3. Run every gated suite listed for the modules being tagged (see "Gated tests") and
#    record the results in the release PR

# 4. Tag the modules that changed (check with `just changed`), then push the tags
just tag brainpool 0.3.1          # the changed library
just tag ti 0.20.3                # any command whose release you're cutting
just push-tags
```

Only tag what actually changed — `just changed` lists modules with commits since their last
tag. Unchanged modules keep their existing tag.

### Reproducible install of a command

`go install` ignores `go.work`, resolves the pinned `go.mod`, and reports its version from
the module build info:

```console
go install github.com/gematik/zero-lab/go/pdp/cmd/zero-pdp@v0.22.2
zero-pdp version  # -> "Zero Policy Decision Point v0.22.2"
```

The `@` takes the bare semver (`v0.22.2`); Go maps the module's `go/pdp` subdirectory to the
`go/pdp/v0.22.2` tag automatically.

If `proxy.golang.org` returns "unknown revision"/404 right after tagging (it negatively
caches a version that didn't exist yet), fetch directly:

```console
go env -w GOPRIVATE=github.com/gematik/zero-lab   # once; installs bypass the proxy/sumdb
go install github.com/gematik/zero-lab/go/epa/cmd/zero-epa@v0.20.3
```

### Reproducible library consumption from another project

```console
go get github.com/gematik/zero-lab/go/brainpool@v1.1.0   # the library's own tag
```

### Reproducible Docker images

The build context includes `go.work`; the version is derived from `git describe` and passed
via `--build-arg VERSION`:

```console
just docker-build epa      # spilikin/zero-epa:<git-describe>            (+ :latest)
just docker-build pdp
just docker-build caddy    # spilikin/zero-caddy:2.11.9-zero.1 (Caddy version, our revision)
just docker-push epa       # build + push
```

For a clean image tag (`0.20.3` instead of `0.20.3-2-g…`), build from a checkout of the tag:

```console
git checkout go/epa/v0.20.3
```

## The golden rule

- **Develop** against `go.work` — local, fast, no tags, no churn.
- **Release** = push the change → `just sync` → `just tag <module> <version>` for each
  changed module → `just push-tags`. Only then do `go install` and tag-pinned Docker builds
  see the new code, because those paths bypass `go.work`.

## `just` recipe reference

| Recipe | Purpose |
| --- | --- |
| `build`, `build-<cmd>` | Build command binaries into `./dist` (version from git tag via ldflags) |
| `versions` | Show the latest tag for every module |
| `changed` | List modules with commits since their last tag |
| `tag <mod> <ver>` | Create the `go/<mod>/v<ver>` release tag |
| `push-tags` | Push all local tags to origin |
| `sync [REF=…]` | Repin in-repo requires to a branch/commit/tag tip |
| `tidy` | `go mod tidy` per module (no version changes) |
| `fuzz [seconds]` | Every `Fuzz…` target of every module, or of `GO_MODULES`, for `seconds` each (default 10); fails on a crash. A short run before a release, long runs after a parser changes |
| `upgrade` | `go get -u ./...` + tidy per module (deliberate dependency upgrade) |
| `docker-build-<cmd>` / `docker-push-<cmd>` | Build / build+push the command's Docker image |
| `update-roots` | Refresh the embedded TSL root certificates |
| `tls-bench` | A cold and a cached TLS server verification per profile of `spec/pki-validation` (`tipki/titls`), on one core; fails when a median exceeds its budget (5 ms cold, 10 µs cached) |
