# zero-lab for agents

zero-lab holds building blocks for the German Telematikinfrastruktur (TI) in two workspaces:
Rust crates in [`rust/`](rust), the maintained core, and Go modules in [`go/`](go), the
servers, relying parties and the ePA client. Specifications both must meet are in
[`spec/`](spec/README.md).

This file is the map. Find the unit here, then read only the document its row names; there
is no need to open every module or README. It states no rules:

- **To change this repository**, the binding rules are in [`CLAUDE.md`](CLAUDE.md) and
  [`docs/`](docs/README.md). Read those the change touches before planning it.
- **To use the `ti` command-line tool**, its only description is
  [`rust/ti-cli/AGENTS.md`](rust/ti-cli/AGENTS.md), which the installed tool prints with
  `ti agent`.
- **To use a library**, read its row's document, then its API: `cargo doc -p <crate>` in
  `rust/`, `go doc ./...` in the module's directory.

Every unit of both workspaces has one row below; `just check` fails when one is missing.

## Which unit for which task

| Task | Rust | Go |
|---|---|---|
| Validate a TI certificate, read or verify the TSL, check OCSP | `ti-pki` | `tipki` |
| Verify a TLS server: a TI service, or an internet host under the hardened Web-PKI profile | `ti-tls` | `tipki/titls` (TI), `egress` (internet) |
| JWS, JWE, JWK, JWT | `jwz` | |
| JOSE and keys on brainpool curves, the TI's algorithm profiles | `ti-jwz` | `brainpool`, `brainpool/josebp` |
| Read or write a PKCS#12 file (`.p12`), also BER and legacy encryption | `ti-pkcs12` | `pkcs12`, `pkcs12/legacy` |
| Call a Konnektor: cards, PINs, signing, `.kon` configurations | `ti-connector-client` | |
| Log in at the IDP-Dienst with a smartcard or a software key | `ti-idpd-client` | `idpd` |
| Get tokens of the FHIR-Directory (VZD) | `ti-directory-client` | |
| Open a ZETA/ASL channel to a ZETA Guard (VAU on ML-KEM-768), as a client | `ti-asl-client` | |
| All of the above from a shell or a script | `ti-cli` (`ti`) | |
| TSL and certificate reports in a browser | `ti-wasm` | |
| Keep a server's key in an HSM, reached through a sidecar | `ti-hsm-sidecar` (`ti-hsm-pkcs11-sidecar`; `ti-hsm-proxy-sidecar` in front of an elder gRPC HSM proxy) | |
| ePA für alle: the VAU channel, a client proxy | | `epa` (`zero-epa`) |
| OpenID Connect login; relying party of the TI's OpenID Federation | | `openid`, `oidf` |
| DPoP proofs, for clients and servers (RFC 9449) | | `dpop` |
| Log users in in front of a web application, and decide who may enter | | `pep/proxy` (`zero-pep-proxy`) |
| Enforce access tokens, DPoP and sessions in front of an HTTP resource | | `pep`, `zaddy` (Caddy) |
| Check an HTTP request before a server's logic sees it; the client's address behind proxies, `Forwarded`; rate limits over replicas | | `httpguard` |
| Outbound connections of a server to the internet | | `egress` |
| Shared state of a server's replicas: sessions, replay detection, revocations, events between replicas | | `kv` with `kv/postgres` or `kv/mariadb` |
| Nonces that need no store | | `nonce` |
| Read, verify, make or update a Hash based Certificate Status List (gemF_HCSL) | | `hcsl` |

## Rust crates

A crate depends only on crates of a lower layer
([Rust profile](rust/docs/design.md#1-role-and-units)). The cores and engines do no I/O: the
host passes the transport, the clock and the keys. `jwz` is published on crates.io; every
other crate is taken by its git tag `rust/<crate>/vX.Y.Z`
([development guide](rust/docs/development.md)).

| Crate | Layer | What it is | Depends on | Read |
|---|---|---|---|---|
| [`rust/ti-types`](rust/ti-types) | vocabulary | Environments and identifiers of the TI; `no_std`, no dependencies | | [README](rust/ti-types/README.md) |
| [`rust/ti-cache`](rust/ti-cache) | vocabulary | HTTP-style caching policy (freshness, revalidation, stale on error) over a store the host supplies | ti-types | [README](rust/ti-cache/README.md) |
| [`rust/jwz`](rust/jwz) | core | JOSE: JWS, JWE, JWK, JWT with an open algorithm registry, keys as functions, pluggable crypto backends, validation profiles | | [README](rust/jwz/README.md), [guide](rust/jwz/docs/guide.md) |
| [`rust/ti-jwz`](rust/ti-jwz) | core | The TI's profiles for jwz (`ti()`, `ti_legacy()`) and brainpoolP256r1 | jwz | [README](rust/ti-jwz/README.md) |
| [`rust/ti-pki`](rust/ti-pki) | core | X.509 validation against the TI PKI: certificate types and profiles, TSL, OCSP, trust bundles; downloads only behind its `load` and `os` features | ti-cache, ti-types | [README](rust/ti-pki/README.md) |
| [`rust/ti-pkcs12`](rust/ti-pkcs12) | core | PKCS#12 decoding, BER and legacy encryption included; encoding behind `encode` | | [README](rust/ti-pkcs12/README.md) |
| [`rust/ti-connector-client`](rust/ti-connector-client) | engine | Client of the Konnektor's SOAP services and its `.kon` configuration; the bindings in `src/api` are generated | ti-cache, ti-pkcs12, ti-pki, ti-types | [README](rust/ti-connector-client/README.md) |
| [`rust/ti-idpd-client`](rust/ti-idpd-client) | engine | Client of the IDP-Dienst: the Authenticator-Modul flow of a Primärsystem | jwz, ti-jwz, ti-pki, ti-types | crate documentation (`src/lib.rs`) |
| [`rust/ti-directory-client`](rust/ti-directory-client) | engine | Client of the FHIR-Directory's Auth-Service: its token paths | ti-types | crate documentation (`src/lib.rs`) |
| [`rust/ti-asl-client`](rust/ti-asl-client) | engine | Client of ZETA/ASL (gemSpec_Krypt chapter 7), the VAU protocol on ML-KEM-768, without I/O: handshake, the checks of the server's signed keys, records | ti-pki, ti-types | [README](rust/ti-asl-client/README.md) |
| [`rust/ti-tls`](rust/ti-tls) | adapter | TLS server verification as rustls verifiers: TI servers through ti-pki, internet servers under the `web` profile | ti-pki | [README](rust/ti-tls/README.md) |
| [`rust/ti-client`](rust/ti-client) | adapter | The native host library: transports over ureq, file storage, and each command's operation as a synchronous API | every crate above | [README](rust/ti-client/README.md) |
| [`rust/ti-cli`](rust/ti-cli) | host | `ti`, the command-line tool; only parses, prompts and prints | ti-client and the cores | [AGENTS.md](rust/ti-cli/AGENTS.md) to use it, [README](rust/ti-cli/README.md) |
| [`rust/ti-wasm`](rust/ti-wasm) | host | TSL and certificate reports as WebAssembly: pure functions, no network, no clock | ti-pki | [README](rust/ti-wasm/README.md) |
| [`rust/ti-hsm-sidecar`](rust/ti-hsm-sidecar) | host | `ti-hsm-pkcs11-sidecar`, a sidecar that serves gematik's HSM proxy interface in its HTTP mapping (JSON over HTTP/1.1) on keys reached over PKCS#11, `ti-hsm-proxy-sidecar`, the same interface on keys an elder HSM proxy holds, called over gRPC (features `pkcs11` and `grpc`, neither image holding the other's), `hsm-provision`, which prepares a software token for development, and `hsm-forward`, which carries the test HSM's socket over TCP; images `ti-hsm-pkcs11-sidecar`, `ti-hsm-proxy-sidecar` and `ti-hsm-demo`, the software HSM to try it with | | [README](rust/ti-hsm-sidecar/README.md), [HTTP profile](rust/ti-hsm-sidecar/docs/http-profile.md), [operating](rust/ti-hsm-sidecar/docs/operating.md) |
| [`rust/traceability`](rust/traceability) | tooling | Writes and checks the crates' requirement traceability tables; a dev-dependency | | `src/lib.rs` |
| [`rust/unsafe-audit`](rust/unsafe-audit) | tooling | Checks that the cores' dependencies hold no `unsafe` beyond the approved exceptions | | [unsafe exceptions](rust/docs/unsafe-exceptions.md) |

## Go modules

Libraries read no environment, flag or file; a command's `cmd/` does
([Go profile](go/docs/design.md#1-role-and-units)). Each module is taken by its git tag
`go/<module>/vX.Y.Z`. A module without a README is described by its package comment, in the
file its row names.

| Module | Layer | What it is | Depends on | Read |
|---|---|---|---|---|
| [`go/bpx509`](go/bpx509) | library | X.509 certificates with keys on brainpoolP256r1, P384r1 and P512r1, which `crypto/x509` refuses, and the curves; public data only, standard library only | | [README](go/bpx509/README.md) |
| [`go/brainpool`](go/brainpool) | library | Private keys on the Brainpool curves (RFC 5639): parsing, signing, ECDH, constant-time on brainpoolP256r1; the curves and certificates of bpx509 under its own names; `josebp`, JOSE on them | bpx509 | [README](go/brainpool/README.md) |
| [`go/pkcs12`](go/pkcs12) | library | PKCS#12 encoding and decoding; `legacy` reads BER and the old encryption schemes | | [README](go/pkcs12/README.md) |
| [`go/tipki`](go/tipki) | library | The TI's PKI in Go: certificate types and profiles, trust bundles read and written (`bundlefile`, `fetch`), OIDs (`oid`), TLS verification under the `ti` profile (`titls`) | bpx509 | [README](go/tipki/README.md) |
| [`go/egress`](go/egress) | library | A server's connections to the internet: the `web` TLS profile and the egress client (https only) | | `doc.go` |
| [`go/httpguard`](go/httpguard) | library | The request checks every server runs first: path, single parameters, Host; the client's address behind trusted proxies (`Forwarded`, `X-Forwarded-For`, `X-Real-IP`, read from the right) and the proxy's own `Forwarded` element; a rate limit per address or identity counted by all replicas over a store of the caller's; standard library only | | [README](go/httpguard/README.md) |
| [`go/hcsl`](go/hcsl) | library | gematik's Hash based Certificate Status List (gemF_HCSL 1.0.0), the format alone: the negative list (`hnl1`) made, signed, verified and read (`New`, `Sign`, `Verify`, `Parse`), the delta between two lists (`Delta`, `Apply`), the names of the files; no I/O, no clock, standard library only; neither the positive list nor the CBOR documents | | [README](go/hcsl/README.md), [traceability](go/hcsl/TRACEABILITY.md) |
| [`go/hsm`](go/hsm) | library | Client of gematik's HSM proxy interface (A_28829) in its HTTP mapping, as ti-hsm-pkcs11-sidecar of rust/ti-hsm-sidecar serves it: `Wrap`/`Unwrap` in the shapes of kv's `Wrapper`/`Unwrapper`, `Signer` a `crypto.Signer` with verified signatures, `Health`; Unix socket, or the caller's `*http.Client` for TLS, mTLS and accepted plaintext (rule 29); net/http and encoding/json/v2 only, no requirement | | `hsm.go`, `signer.go` |
| [`go/kv`](go/kv) | library | Key/value store with TTLs behind one interface, in memory; two classes of records, durable and ephemeral (`Durability`); sealed records; a bus of messages between replicas (`Bus`); keychain entries wrapped by any key service (`Wrapper`, `Extend`); `revoked` sets; `schema` (numbered schema steps, the version check) and `kvtest` (the contract tests of a backend); no requirement outside the standard library | | [guide for hosts](go/kv/docs/hosts.md), `kv.go` |
| [`go/kv/mariadb`](go/kv/mariadb) | library | The MariaDB backend of kv (go-sql-driver/mysql), a module of its own; written for one node, replicas and Galera with several writing nodes; `Migrate` applies its schema steps, `Open` checks the version and runs no DDL | kv | `mariadb.go`, `migrate.go` |
| [`go/kv/postgres`](go/kv/postgres) | library | The PostgreSQL backend of kv (pgx), a module of its own so that only programs that wire it carry the driver; `Migrate` applies its schema steps, `Open` checks the version and runs no DDL | kv | `postgres.go`, `migrate.go` |
| [`go/nonce`](go/nonce) | library | Nonces that verify themselves (AES-256-GCM), no store | | `nonce.go` |
| [`go/dpop`](go/dpop) | library | DPoP (RFC 9449) for clients and for servers that check proofs | | [README](go/dpop/README.md) |
| [`go/openid`](go/openid) | library | OpenID Connect login by authorization code with PKCE; `providers`, the list of identity providers a server offers | | `openid.go` |
| [`go/otlp`](go/otlp) | library | A server's spans, log records (events by `eventName`) and metrics to an OpenTelemetry collector over OTLP/HTTP JSON, on the standard library: bounded queues that drop and count, a flush on shutdown, W3C trace context; for the servers of other repositories | | `doc.go` |
| [`go/oidf`](go/oidf) | library | Relying party of the gematik OpenID Federation: entity statement, verified fetches, logins at federated providers | openid | `oidf.go` |
| [`go/oidftest`](go/oidftest) | test | A federation master and a sektoral IDP on one test server, imported by tests only; `cmd/oidftest-server`, the TEST-ONLY image `zero-oidftest` that serves it in a test cluster under a host name, for relying parties behind go/egress | oidf, openid; egress in its tests | `oidftest.go`, `cmd/oidftest-server/main.go` |
| [`go/idpd`](go/idpd) | library | Client of the IDP-Dienst: relying party of its code flow, and the Authenticator that answers its challenge | brainpool, egress, openid, pkcs12, tipki | `client.go` |
| [`go/pep`](go/pep) | library | Policy enforcement point for HTTP: enforcers on access token, DPoP proof or session cookie, denials as OAuth errors; the ZETA headers from the verified token, the authorization server's keys, RFC 9728's protected-resource metadata | dpop | `pep.go` |
| [`go/pep/proxy`](go/pep/proxy) | command | `zero-pep-proxy`, a login gateway after the model of oauth2-proxy for the TI and OpenID Connect: logins at the IDP-Dienst, the OpenID Federation and plain providers, access rules over profession, Telematik-ID, group or mail domain, identity headers; behind an edge or as the reverse proxy | pep, oidf, idpd, openid, kv, kv/postgres, egress, httpguard | [design](go/pep/proxy/docs/DESIGN.md) |
| [`go/zaddy`](go/zaddy) | command | `zero-caddy`, a Caddy build with pep as its handlers (`enforce_policy`, `protected_resource_metadata`) and the ZETA PEP headers | pep, dpop, nonce, egress, httpguard | [README](go/zaddy/README.md) |
| [`go/epa`](go/epa) | command | `zero-epa`, a client of ePA für alle: the VAU channel (`vau`), authorization, a proxy with a developer portal; drives the Rust `ti` for brainpool identities and PKI (`ti`) | brainpool, egress, httpguard, tipki | `authz.go` |
| [`go/metsubushi`](go/metsubushi) | command | A pod smoke-test endpoint that echoes the request and shows pod information, answers bodies of a chosen size and echoes over WebSocket | | [README](go/metsubushi/README.md) |

## Shared specifications

Where Rust and Go implement the same function, a specification with rule identifiers, result
codes and a test corpus decides, not either implementation ([`spec/`](spec/README.md)).

| Specification | Topic | Implemented by |
|---|---|---|
| [`spec/pki-path`](spec/pki-path/README.md) | Certificate chains from a trust bundle | ti-pki, tipki |
| [`spec/pki-profiles`](spec/pki-profiles/README.md) | Certificate types, admission, validation profiles | ti-pki, tipki |
| [`spec/pki-validation`](spec/pki-validation/README.md) | TLS server certificates under the `ti` and `web` profiles | ti-pki, ti-tls, tipki/titls, egress |
| [`spec/tsl-detached`](spec/tsl-detached/README.md) | TSL verification by the detached signature | ti-pki |
| [`spec/tsl-xmldsig`](spec/tsl-xmldsig/README.md) | TSL signer, update, anchor change, CA status | ti-pki |
| [`spec/pkcs12`](spec/pkcs12/README.md) | PKCS#12 decoding and encoding | ti-pkcs12, pkcs12 |

## Where the rest is

| What | Where |
|---|---|
| Principles, architecture, design rules, conventions | [`docs/`](docs/README.md) |
| Building, checking, releasing a workspace | [`rust/docs/development.md`](rust/docs/development.md), [`go/docs/development.md`](go/docs/development.md) |
| What changed in a release | [`rust/ReleaseNotes.md`](rust/ReleaseNotes.md), [`ReleaseNotes.md`](ReleaseNotes.md) (Go) |
| Requirement to code to test, per crate | `rust/<crate>/docs/traceability.md` |
| Open work, decisions | [`backlog/`](backlog), used through the `backlog` CLI ([rules](docs/conventions/backlog.md)) |
