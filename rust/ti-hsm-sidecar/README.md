# ti-hsm-sidecar

The HSM proxy sidecar of a workload of the gematik Telematikinfrastruktur (TI): gematik's
HSM proxy interface (`gematik.zetaguard.hsmproxy.v1.HsmProxyService`, gemSpec_ZETA A_28829)
in the HTTP mapping its proto declares, JSON over HTTP/1.1 on a Unix socket
([HTTP profile](docs/http-profile.md)). The workload reaches its key through the sidecar; the
vendor's library is never in the workload's image ([servers](../../docs/design/servers.md),
rule 6). Two binaries, one interface, one keys file and its rotation:

- `ti-hsm-pkcs11-sidecar` reaches every key over PKCS#11: a software token in development and
  a vendor's module in production get the same calls;
- `ti-hsm-proxy-sidecar` (TASK-512) calls an elder HSM proxy over gRPC, a ZETA 1.3 or 2.0 HSM
  proxy or ngx_pep's `hsm_sim`, for a workload that speaks the HTTP mapping while its keys
  stay behind such a proxy. It holds no PKCS#11, and the PKCS#11 sidecar no gRPC.

The layers of one crate, each usable without the next:

| Layer | What | Depends on |
|---|---|---|
| Core | `HsmProxy`: the six operations of the interface without a transport, the keys it was told to serve and their kinds, input limits, hashing a message and fitting the hash to the curve, the forms of a signature and a public key, refusals as `Failure`; it asks a `KeyBackend` for the private-key operation | the PEM/DER/JWK encoders, sha2; not cryptoki |
| Sidecar | `sidecar`, behind `http`: what both binaries share: the command line and its probes, the listener's configuration, the keys file read again while serving, the background check of the health and its log lines, the end on SIGTERM | the transports |
| gRPC backend | `GrpcBackend`, behind `grpc`: the elder's `HsmProxyService` with the client generated from `proto/` (`src/backend/grpc/generated`), over hyper's HTTP/2 on TLS, mTLS or accepted plaintext, each call bounded; the elder's status codes become the profile's errors | tonic without its transport, prost, hyper |
| PKCS#11 backend | `Pkcs11Backend` on the adapter (`Module`, `Token`, `Pool`): load a module, log in, find keys by label and check them, `CKM_ECDSA` over a digest, `CKM_AES_GCM`, a fixed pool of sessions, recovery of lost ones. One generic way to a key for every vendor's module: no per-vendor code | `cryptoki` |
| Provisioning | `provision` and the binary `hsm-provision`, behind `simulator`: a software token with TEST-ONLY PINs and the keys of the keys file, made at random or derived from a seed | the adapter, hmac, p256, p384 |
| Transports | `transport`: the listener (Unix socket, TCP with own TLS or mTLS, TCP in plaintext the operator accepts) and its TLS; `transport::http`, behind the `http` feature (on by default): the six operations in the HTTP mapping, rules HP-1 to HP-10 of the [HTTP profile](docs/http-profile.md), and the probe of `ti-hsm-pkcs11-sidecar health` | tokio, rustls; hyper |

`proto/` is gematik's contract, kept as it is. `ti-hsm-proxy-sidecar` compiles the client
`just hsm-sidecar-codegen src/backend/grpc/generated` writes of it, and
`just hsm-sidecar-codegen-check` holds the two to each other; nothing else is generated.

## Running

```console
just hsm-sidecar-simulator   # a developer's local run: hsm-provision, then ti-hsm-pkcs11-sidecar, on a fresh SoftHSM2 token
just hsm-sidecar-softhsm2    # the suites against a token: SoftHSM2 2.7, or TI_HSM_PKCS11_MODULE_PATH
just hsm-sidecar-utimaco     # the same suites against Utimaco's simulator, with UTIMACO_SDK_ZIP (vendor/utimaco)
just hsm-sidecar-test-hsm    # ti-hsm-pkcs11-sidecar's way to simulate: one central test HSM (SoftHSM2 behind p11-kit), the production image connects (test-hsm)
just hsm-sidecar-hsm-sim     # ti-hsm-proxy-sidecar's way to simulate: gematik's published hsm_sim over plaintext, TLS and mTLS, the suite and the image
just fuzz-ti-hsm-sidecar     # the request bodies' readers under cargo-fuzz (nightly)
```

Features:

| Feature | Default | What it adds | Where |
|---|---|---|---|
| `transport` | with `http` | what every transport shares: the listener (Unix, TLS, plaintext) and the TLS on rustls | every build that serves |
| `http` | on | the HTTP transport, the module `sidecar` and the `health` probes | every build that serves |
| `pkcs11` | on | the PKCS#11 adapter and backend, `ti-hsm-pkcs11-sidecar`; `cryptoki` | the PKCS#11 image |
| `grpc` | off | the gRPC backend and `ti-hsm-proxy-sidecar`; tonic, prost, hyper's HTTP/2 | the proxy image: `--no-default-features --features http,grpc` |
| `simulator` | off | the module `provision` and the binary `hsm-provision`: a software token provisioned with TEST-ONLY PINs and its keys; the binary `hsm-forward`, the test HSM's forwarder ([test-hsm](test-hsm/README.md)) | the image `ti-hsm-demo` and the tests only |
| `conformance` | off | the probes the token suite asks a token with: a misuse it must refuse, a secret value it must not give out, a given GCM IV; implies `simulator` | the test suite only |

A production build has neither `simulator` nor `conformance` (servers.md rule 17). `ti-hsm-pkcs11-sidecar`
has no simulator mode in any build: it finds the keys it is told to serve and makes none, and
`just nonprod-absent` checks that it holds no TEST-ONLY material with or without `simulator`.

The binary `ti-hsm-pkcs11-sidecar` is configured by its environment:

| Variable | Meaning |
|---|---|
| `HSM_SIDECAR_LISTEN_URL` | where it listens, the scheme is the mode (servers.md rule 29): `unix:///absolute/path` inside the pod; `https://host:port` with its own TLS; `http://host:port` in plaintext the operator accepts, loopback included |
| `HSM_SIDECAR_LISTEN_TLS_CERT_PATH`, `_KEY_PATH` | for `https://`: the certificate chain and key, PEM, read at start; a key that does not match, or a certificate not valid now, stops the start |
| `HSM_SIDECAR_LISTEN_TLS_CA_PATH`, `_PEER_NAME` | for mTLS: the client CA bundle, and the identities admitted, DNS names or URIs (SPIFFE IDs), comma-separated; one without the other stops the start |
| `HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED` | for `http://`, on loopback too: `true` is the operator's statement that the deployment protects the connection and decides who calls; the sidecar then neither encrypts nor checks the caller. Unset, plaintext stops the start; any other value too |
| `HSM_SIDECAR_PKCS11_MODULE_PATH` | the PKCS#11 module |
| `HSM_SIDECAR_PKCS11_MODULE_SHA256` | its SHA-256 in hex, checked before it is loaded (rule 7) |
| `HSM_SIDECAR_TOKEN_LABEL` | the token |
| `HSM_SIDECAR_USER_PIN_PATH` | a file with the user PIN |
| `HSM_SIDECAR_KEYS_PATH` | the keys to serve: `{"keys": [{"key_id": "…", "kind": "ecdsa-p256"}]}`, kinds `ecdsa-p256`, `ecdsa-p384`, `aes-256-gcm`. An entry may add `"callers": ["spiffe://zeta/pep", …]`, the identities of the mTLS allowlist that may use the key (A_28830); a call by another is refused with `PERMISSION_DENIED`. Callers need an mTLS listener, the only mode that tells callers apart, and must be on its allowlist; otherwise the start stops. An entry may also add `"label"`, the key's label in the store when it differs from the `key_id`, and `"role"`, `future`, `active` or `deprecated`, for a key under rotation (below). The file is read again while serving |
| `HSM_SIDECAR_KEYS_INTERVAL_MS` | how often the keys file is read again, default 10000 |
| `HSM_SIDECAR_GCM_IV` | `random` (C_GenerateRandom, which SoftHSM2 needs) or `token` (an HSM that makes the IV, as in FIPS mode) |
| `HSM_SIDECAR_SESSIONS` | sessions on the token, default 4 |
| `HSM_SIDECAR_SESSION_WAIT_MS` | how long a call waits for a free session before UNAVAILABLE, default 2000 |
| `HSM_SIDECAR_HEALTH_INTERVAL_MS` | how often the background check asks the token, default 5000; a check is bounded to it and at most 3 s |
| `HSM_SIDECAR_START_TIMEOUT_MS` | how long the start waits for the module to initialise, find the token and open its sessions, default 10000; below what the startup probe allows (below) |

A key of the list that is not on the token, or not fit for its kind (extractable, of another
kind, without its one use), stops the start, as does a token that does not offer the mechanism
the key's kind needs (`CKM_ECDSA`, `CKM_AES_GCM`). A message to sign is hashed by the sidecar,
and the hash fitted to the curve as ECDSA does, so no token is asked for `CKM_ECDSA_SHA*`. A
vendor's HSM is provisioned by its own tools.

A key under rotation is served under the same `key_id`s throughout, one per role, and the
keys file moves the labels behind them (servers.md rule 8, a key set under rotation): the
next generation is provisioned and announced as `future`, then becomes `active` with the
previous one `deprecated`, then the deprecated entry is dropped and its key deleted from the
store. A key's role decides what it is used for:

| Operation | no role | `future` | `active` | `deprecated` |
|---|---|---|---|---|
| `Sign`, `Encrypt` | yes | no | yes | no |
| `Decrypt` | yes | no | yes | yes |
| `GetPublicKey`, `GetCertificate` | yes | yes | yes | yes |

Anything else is refused with `FAILED_PRECONDITION`. A changed keys file is taken as a
whole, outside the request path, once it parses, its callers hold on the listener and every
key of it is found fit in the store as at start; a call in flight finishes on the set it
started with. The set taken is logged as `keys in force`, with the file's SHA-256, which an
operator compares across instances to see that every one has switched, and each `key_id`
with its label and role. A file that fails a check leaves the set in force and is logged
once as `keys file not taken`, with the reason and how many changes were refused so far.

`hsm-provision` (feature `simulator`) prepares a software token before `ti-hsm-pkcs11-sidecar` starts. It
reads `HSM_SIDECAR_PKCS11_MODULE_PATH`, `HSM_SIDECAR_TOKEN_LABEL` and `HSM_SIDECAR_KEYS_PATH` as
`ti-hsm-pkcs11-sidecar` does, initialises the token with TEST-ONLY PINs if it is not, puts each listed key
that is not there on it, writes the user PIN to `HSM_SIDECAR_USER_PIN_PATH` (mode 0600), and with
`-- <command>` runs the command in its place, giving it `HSM_SIDECAR_PKCS11_MODULE_SHA256` of the
module it provisioned unless set:

| Variable | Meaning |
|---|---|
| `HSM_PROVISION_SEED_PATH` | a file of at least 16 bytes whose SHA-256 is the seed keys are derived from (HKDF-SHA256 over the seed, the kind and the key's label) and put on the token, so that every run and replica with the seed has the same keys; without it they are made at random. TEST-ONLY: a derived key is as secret as the seed |
| `HSM_PROVISION_IMPORT_DIR` | a directory of signing keys' files, as a mounted Secret: `<label>.key.pem`, a PKCS#8 key on the key's curve, imported instead of one made or derived; `<label>.crt.pem`, its certificate, put on the token under the key's label, where `GetCertificate` finds it, for a client that asks for one, as gematik's Java provider does. A certificate alone certifies the key made or derived. A name of neither kind, a key not listed or not signing, a key file group or others can write (rule 27), a certificate for another key stop the provisioning; names starting with a dot are skipped |

Each process gets a token directory of its own: two that provision one directory at once can
each make a missing key, which leaves two keys under one label.

## ti-hsm-proxy-sidecar

Everything but the backend is the PKCS#11 sidecar's: `HSM_SIDECAR_LISTEN_*`, `HSM_SIDECAR_KEYS_PATH`
and `_KEYS_INTERVAL_MS`, `HSM_SIDECAR_HEALTH_INTERVAL_MS`, the probes and the log lines. The
backend:

| Variable | Meaning |
|---|---|
| `HSM_SIDECAR_UPSTREAM_URL` | the elder HSM proxy, the scheme is the mode (servers.md rule 29): `https://host:port`, or `http://host:port` in plaintext the operator accepts |
| `HSM_SIDECAR_UPSTREAM_TLS_CA_PATH` | for `https://`: the CA bundle the elder's certificate is verified against, for the host dialled; required |
| `HSM_SIDECAR_UPSTREAM_TLS_CERT_PATH`, `_KEY_PATH` | for mTLS: the sidecar's certificate chain and key, PEM, checked at start as a listener's are; both or neither |
| `HSM_SIDECAR_UPSTREAM_PLAINTEXT_ACCEPTED` | for `http://`: `true`, the operator's statement that the deployment protects the connection; anything else, or unset, stops the start |
| `HSM_SIDECAR_UPSTREAM_TIMEOUT_MS` | the bound of each call to the elder, default 5000 |

A key's label in the keys file is the elder's `key_id`, so `hsm_sim`'s `sig.p256` can be
served as `sig-p256`, and a rotation moves the elder's `key_id` behind a stable one. At start
the elder's `HealthCheck` must answer SERVING, and each signing key's public key must be a
point on its kind's curve; a key-encryption key cannot be looked up without using it and is
found at its first use. The elder's status codes become the profile's errors: `NOT_FOUND`
as a key the store lacks, `INVALID_ARGUMENT` on `Decrypt` as data that does not
authenticate, `FAILED_PRECONDITION`, `UNIMPLEMENTED` and `UNAVAILABLE` as themselves, a
timeout as `UNAVAILABLE`, anything else as `INTERNAL`; the message names the operation, the
key and the elder's code. `hsm_sim` answers a tag that does not authenticate with `INTERNAL`,
which the sidecar passes on as such.

`just hsm-sidecar-hsm-sim` runs gematik's published `hsm_sim` image, pinned by digest, once
over mTLS with a plaintext listener beside it and once over TLS, with TLS material made for
the run; it runs the suite `http_grpc` against both, then starts the image
`ti-hsm-proxy-sidecar:local` over mTLS until it reports SERVING. `hsm_sim` is published for
linux/amd64 only and runs emulated on other hosts.

## Images

Three images, built from `rust/`, on base images pinned by digest:

| Image | Holds | Production |
|---|---|---|
| `ti-hsm-sidecar` | `ti-hsm-pkcs11-sidecar`, in front of an HSM's PKCS#11 module | yes |
| `ti-hsm-proxy-sidecar` | `ti-hsm-proxy-sidecar`, in front of an elder HSM proxy | yes |
| `ti-hsm-demo` | a software HSM to try the sidecar with, `hsm-provision`, `hsm-forward` and `p11-kit-client.so` ([test-hsm](test-hsm/README.md)) | never |

`ti-hsm-sidecar`: the binary on `gcr.io/distroless/cc` (glibc), no module, no simulator. In production the vendor's module is
mounted read-only and named with its SHA-256; in development and tests the same image connects to
the test HSM, with `p11-kit-client.so` mounted the same way ([test-hsm](test-hsm/README.md)). There
is no image of the sidecar with a token of its own: one token per pod could not practise what an HSM's
administration does, provisioning once, rotating and restarting under running sidecars.

```console
docker build -f ti-hsm-sidecar/Dockerfile -t ti-hsm-sidecar .
```

The image runs under any UID with group 0 and a read-only root filesystem (servers.md rule
27); it writes only the socket's directory, an `emptyDir` or tmpfs. Dynamic linking is the one exception to rule 4, for `dlopen` of
the module.

`ti-hsm-proxy-sidecar`: a static musl binary on `scratch` (rule 4), with neither PKCS#11 nor
anything that loads a library; `just hsm-sidecar-apart` checks that each sidecar's dependencies
hold nothing of the other's.

```console
docker build -f ti-hsm-sidecar/Dockerfile.proxy -t ti-hsm-proxy-sidecar .
```

Each image has the licence texts of what it is built from in `/usr/share/licenses`: `LICENSE` is
this crate's, `crates.txt` lists the crates with their licences, `crates/` and `rust/` hold
their texts and the standard library's (`licenses.sh`, which stops the build at a crate without
a text). Those of the Debian packages of the base are in `/usr/share/doc`.

`just hsm-sidecar-images-push` publishes the three under the crate's version for linux/amd64 and
linux/arm64, from the commit of its tag only ([development](../docs/development.md#releasing)).

## Health in a pod

A kubelet's HTTP probe reaches a port, not a Unix socket, so the probes are `exec` probes of
the binary itself, which needs no shell. `ti-hsm-pkcs11-sidecar health` asks `GET /v1/health`
(HP-8) on the listener the environment names: the socket; on TCP the port on loopback where the
address is unspecified; over TLS accepting the one certificate of
`HSM_SIDECAR_LISTEN_TLS_CERT_PATH` and no other. `/v1/health` needs no client certificate over
mTLS, and every other operation one of the allowlist. On a TCP listener in plaintext a
kubelet's `httpGet` probe of `/v1/health` works as well.

- `ti-hsm-pkcs11-sidecar health ready` exits 0 if `/v1/health` says SERVING. A background
  check asks the token every `HSM_SIDECAR_HEALTH_INTERVAL_MS` and keeps what it found; every
  session being busy counts as SERVING. A check is bounded to the interval and at most 3 s:
  a token that does not answer within it counts as NOT_SERVING, and a check still running
  is not started again on top of it. A state older than three intervals is NOT_SERVING.
  `/v1/health` reads the kept state and never takes a session, so it answers within the
  probe's timeout while the token hangs.
- `ti-hsm-pkcs11-sidecar health live` exits 0 if the listener answers at all. A restart does not bring
  back an HSM, so liveness does not ask the token.
- The start is bounded (TASK-483). A module may wait on its HSM without a bound of its own:
  `p11-kit-client.so` blocks in `C_Initialize`, and in later calls, for as long as the far end
  of its connection accepts and does not answer, as a connection to an HSM that is away or
  just starting does. Such a call cannot be cancelled, nor the module initialised again beside
  it, so the sidecar logs `opening the token` first, gives the module
  `HSM_SIDECAR_START_TIMEOUT_MS` (10 s) to initialise, find the token and open its sessions,
  and otherwise exits 1 with a message naming the module and the token. The platform starts it
  again with its back-off, so keep the bound below what the startup probe allows (60 s in the
  examples). Once started, a lost HSM is the pool's to recover (TASK-480), not a restart's.
- A check that stays blocked ends the sidecar (TASK-492). A module call that never returns
  holds its session for good and cannot be cancelled, so once one background check has stayed
  without an answer for three rounds (3 s, then two more intervals: about 13 s by default) the
  sidecar exits 1 with `the token has not answered one check for 3 rounds`, without waiting
  for the calls in flight, and the platform starts it again. A token that answers with an
  error, as one whose HSM is away, is not a blocked call: the sidecar stays up, NOT_SERVING.
- On SIGTERM the sidecar reports NOT_SERVING and keeps its listener open while the calls in
  flight finish: `/v1/health` answers NOT_SERVING and a new call UNAVAILABLE. Then the
  listener closes (HP-10).
- Each change of the state, the first after start included, is one JSON line on stdout:
  `{"time":…,"level":"WARN","msg":"health changed","from":"SERVING","to":"NOT_SERVING","reason":…}`,
  `from` being `STARTING` for the first, `INFO` when it turns SERVING. The reason names the operation and the PKCS#11
  return code, never data, a PIN or key material.

The images declare the same as Docker's `HEALTHCHECK` (`/ti-hsm-pkcs11-sidecar health ready`), so Docker
and compose ask what Kubernetes asks.

```yaml
initContainers:
  - name: ti-hsm-pkcs11-sidecar
    restartPolicy: Always    # a native sidecar: the workload starts once the startup probe passes
    startupProbe:   { exec: { command: ["/ti-hsm-pkcs11-sidecar", "health", "ready"] }, periodSeconds: 1, failureThreshold: 30 }
    readinessProbe: { exec: { command: ["/ti-hsm-pkcs11-sidecar", "health", "ready"] }, periodSeconds: 10 }
    livenessProbe:  { exec: { command: ["/ti-hsm-pkcs11-sidecar", "health", "live"] },  periodSeconds: 20 }
```

A session the token lost (a restart, a logout) is replaced and its key found again by its
label; the call that met the loss is tried once more. A key found on the token is served
only if it is of the kind listed and sensitive and not extractable; a certificate only if
it certifies the key that signs.

Not here yet: a peer check on the socket (rule 8), certificate chains
beyond the end entity, P-521 and the brainpool curves in the interface, fuzz targets for
the keys file and the public point (TASK-397); the request bodies are fuzzed
(`just fuzz-ti-hsm-sidecar`). The sidecar exports no metrics, by the
maintainer's decision (TASK-405): the workload that calls it counts what it used, in its own
metrics, and a change of health is the log line above.

## Attestation to the HSM

gemSpec_ZETA A_28747 lets the ZETA keys be used only through an HSM proxy that is either
attested to the HSM, or paired with it in a documented key ceremony with access credentials
exclusive to the proxy; paired, A_28814 asks the proxy to seal those credentials so that only a
correctly started proxy has them after a restart. The sidecar takes the pairing: it needs no code
in the HSM and works with every vendor and with SoftHSM2. Sealing its credentials is not done yet
(TASK-403): today the PIN is a file.

Attested to the HSM means code inside the HSM that checks an attestation before a key is used.
What was found on 2026-11-20 (specifications checked through gemspec; the rest from the vendors'
public pages):

| Where | Attestation checked inside the HSM | Source |
|---|---|---|
| ePA für alle, Aktensystem | required: the VAU-Token-Modul runs only in the VAU-HSM and checks the attestation token and that VAU software and hardware are known to the HSM, fresh and replay-proof; the reference hashes come in under four eyes with gematik | gemSpec_Aktensystem_ePAfueralle 1.8.2 A_25281, A_25282-05, A_24667, A_24611-09, A_24612-07 |
| PoPP-Service | required: the HSM validates VAU images and tells PoPP and **ZETA Guard** images apart | gemSpec_PoPP_Service 1.1.0 A_26602 |
| E-Rezept Fachdienst | the specification asks for technical means only (A_19713); IBM's public `eRP-FD/vau-hsm` is a C firmware module for Utimaco CryptoServer that checks TPM 2.0 quotes covering secure boot and the SGX enclave, enrolled in a ceremony with gematik | gemSpec_FD_eRp 2.6.0; github.com/eRP-FD/vau-hsm |
| ePA SGD | a firmware module, evaluated for gematik, that checks certificates, not attestation | gemSpec_SGD_ePA 1.6.0 A_17907, A_17917 |
| ZETA HSM proxy, HCC, NCPeH | not required: attestation is checked in front of the HSM by a paired component | gemSpec_ZETA A_28747, A_28814; gemSpec_HCC A_29099, A_29102; NCPeH A_28104 |

So a ZETA Guard needs the HSM to check images only where it runs inside a PoPP-Service
(A_26602); that is vendor code, not something the sidecar or SoftHSM2 can provide.

| HSM | Code inside it | Can make a key usable only after a check | Simulator that runs that code |
|---|---|---|---|
| Utimaco CryptoServer, u.trust GP | firmware modules (SDK, C) | yes, a module that holds the key; the module leaves FIPS mode | yes, the SDK's: Linux i386 or Windows, no arm64, test and evaluation only |
| Entrust nShield 5 | CodeSafe 5 (SEE) | yes, a key's ACL binds it to the signed image; FIPS unaffected by Entrust's statement | none found |
| Thales Luna | Functionality Modules | only through its own commands; PKCS#11 cannot be intercepted; not FIPS | none ("no emulation mode") |
| Thales ProtectServer | Functionality Modules | yes, PKCS#11 can be patched | an emulation behind the customer portal |
| Azure, AWS, Google | none | a service policy outside the HSM only | — |
| SoftHSM2, Kryoptic | no extension point | only by patching the token | — |

Open: the HSMs and attestation formats of the ePA systems; whether any TI HSM checks AMD SEV-SNP
or Intel TDX evidence directly; how gematik weighs an HSM running such a module against the FIPS
or CC certificate it requires.

## Simulator token and ngx_pep's hsm_sim

The test HSM brings SoftHSM2 2.7.0, built from source (maintainer, 2026-11-20). Kryoptic
was weighed and not taken: its token has no brainpool curves, macOS is untested upstream, its
default build does not build on Debian bookworm, and fixes for sensitive keys were not yet in a
release.

ngx_pep's `hsm_sim` stays beside the sidecar; the choice is ngx_pep's. `ti-hsm-proxy-sidecar`
serves the sidecar's interface in front of it (above). `ti-hsm-pkcs11-sidecar` at the
test HSM serves the same operations in the interface's HTTP mapping, not over gRPC, so a
gRPC client reaches it only through a transcoder; the other differences:

| | `hsm_sim` | `ti-hsm-pkcs11-sidecar` at the test HSM |
|---|---|---|
| Keys | derived from the `key_id` by HKDF, the curve from its suffix (`.p256`, …), so every replica has the same key | listed in `HSM_SIDECAR_KEYS_PATH` with their kind; made on the token at random by `hsm-provision`, or derived from `HSM_PROVISION_SEED_PATH` and put on it, the same in every replica; a key not listed is not found |
| Way to the key | in process, OpenSSL | PKCS#11, as with a vendor's HSM |
| Listener | gRPC on TCP, TLS optional | HTTP/1.1 on a Unix socket, or on TCP with own TLS/mTLS or in plaintext the operator accepts |
| Certificates | issued by a configured CA | the one the token keeps under the key's label, if any; provisioned, the one of `HSM_PROVISION_IMPORT_DIR` |

How an operator brings a vendor's module into the pod, what the image holds and what was
verified of each vendor's terms is in [docs/operating.md](docs/operating.md).

What SoftHSM2 does on this path, its throughput and the earlier transport comparison are in
[docs/softhsm2.md](docs/softhsm2.md).

`publish = false`; the crate is not released.
