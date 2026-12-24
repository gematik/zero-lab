# Release Notes

# Release go/metsubushi v0.4.0

### added
- `GET /api/bytes/{n}` and `GET /api/stream/{n}` answer a body of a chosen size, whole or in chunks, to test a
  gateway in front of the smoke test with more than a few hundred bytes of JSON (TASK-556). The body follows from
  `?seed=`, so a client computes it without the server; its SHA-256 is in `X-Body-Sha256`. `?format=hex` answers
  the same bytes as hexadecimal text, for a client that prints a body as text.
- The echo answers `bodyLength` and `bodySha256` of a request body.
- `GET /api/ws` is a WebSocket echo (RFC 6455) without a new dependency.
- `METSUBUSHI_MAX_BYTES` (100 MiB), `METSUBUSHI_WS_MAX_MESSAGE_BYTES` (1 MiB) and `METSUBUSHI_WS_IDLE_TIMEOUT`
  (5m) bound them; a value that does not parse stops the start.

### verified
- `just check-changed` in go/ on the branch. Behind ZETA Guard's PEP on a test host with gematik's zeta CLI: bodies
  from 1 KiB to 8 MiB through ZETA/ASL and to 50 MiB without it arrive unchanged, an upload of 5 MiB is echoed
  with its digest, and `zeta ws` gets messages of up to 900 KB back unchanged.

# Release go/kv v0.16.0

What no consumer called is gone, about 30 % of the code that is not tests (backlog doc-11). A host that uses none of
the names below builds as before.

### breaking
- The feed is gone: `Feed`, `Follower`, `Cursor`, `Event`, `Stream`, `NewSealedFeed`, `WithSealedEvents` and their
  errors, with the suites of `kvtest` for it (TASK-553). `Bus` and `kv/revoked` stay.
- The transactions are gone: `Transactor`, `Tx`. `SetMany`, `Swap`, `SetIfAbsent` and `Take` are atomic as before.
- `Resealer.Rename`, `WithKeychainAgreement` and `Keychain.Ready` are gone (TASK-552).
- With the feed goes `ErrRewound`: no library notices any more that a database went back after a failover or a
  restore. `docs/hosts.md` says what a host does after one.

### fixed
- `CountMarkedOther` of the memory store read the number of records outside its lock.

# Release go/kv/postgres v0.19.0 and go/kv/mariadb v0.9.0

### breaking
- go/kv v0.16.0: the stores have neither feed nor transactions, and `WithFeedPoll` is gone (TASK-553).

### changed
- No schema step changed, so there is nothing to migrate. The steps still create `kv_feed` and `kv_topic`, but the
  stores no longer read or write them, and `Cleanup` no longer deletes from `kv_feed`. A store's user needs no
  rights on the two tables.

# Release go/oidf v0.56.0 and go/oidftest v0.3.0

The keys of a relying party change with an overlap, so that no login fails while an IDP still has the statement of
before (TASK-546). The live `TestFederation` passed against https://app-ref.federationmaster.de on 2026-12-17.

### added
- go/oidf: `Keys.SignBeside`, the signing keys the statement names beside the one in use (gemSpec_IDP_FedMaster
  A_28859); `Keys.DecryptBeside`, ID token keys that decrypt by their kid and are not published (gemSpec_IDP_FD
  A_28209); `Keys.ClientBeside`, the client certificates published beside the one presented. The host decides when a
  key moves. `FileConfig`, and with it zero-pep-proxy, has no members for them.
- go/oidftest: the test IDP takes any client certificate the statement names, not only the first (RFC 8705 section 2.2).

### changed
- go/openid v0.56.0.

# Release go/pep/proxy v0.9.0

zero-pep-proxy is a login gateway for the TI and OpenID Connect, and that alone (TASK-536).

### breaking
- **Access rules are required.** `access.yaml` (`PEP_ACCESS_PATH`) says who may enter, by profession, Telematik-ID,
  group, mail domain and more; without it the server does not start. Until now everybody who could log in was
  admitted. A deployment that wants that says so with `any: true` for a provider. The rules hold for the sessions that
  exist, from the first request on.
- `/oauth2/auth` answers 403 to a user no rule admits. An edge that sends a browser to the login on 403 makes a loop:
  send it there on 401 only, as the Caddyfile of the repository now does. The endpoint takes the parameter `access` and
  denies a request with any other.
- The PDP backend is gone, and with it the tokens an application was handed: `PEP_BACKEND`, `PEP_AS_ISSUER`,
  `PEP_CLIENT_ID`, `PEP_CLIENT_SIGNING_KEY_PATH`, `PEP_REDIRECT_URI`, `PEP_SCOPES`, `PEP_API_UPSTREAM` and
  `inject: dpop` stop the start, and so does `scope` in a route.
- `X-Auth-Request-User` is always `sub`; a plain provider's `preferred_username` has a header of its own.
  `X-Auth-Request-Email` is set only for an address the provider sends with `email_verified: true`.
- `X-Auth-Request-Identity` goes out only with `PEP_IDENTITY_HEADERS=identity` or `headers: [identity]` on a route,
  since it holds the KVNR of an insured person.
- A template directory needs `denied.html`.
- go/kv/postgres v0.18.0: the schema has a new step. Run `zero-pep-proxy migrate` before the rollout.

### added
- The same identity from the IDP-Dienst, the OpenID Federation and plain providers: `X-Auth-Request-Profession` and
  `X-Auth-Request-Organization`, and `X-Auth-Request-TI-ID` where it is asked for. A plain provider cannot claim a
  profession.
- `/livez` and `/readyz`, on the listener or on one of their own (`PEP_HEALTH_LISTEN_URL`). An application behind the
  gateway cannot have these two paths.
- `-config-test` checks the configuration without starting.
- The signed-out page offers the sign-out at a plain provider that has one.

### changed
- A session keeps no token of the provider. Sessions of v0.8.0 go on, and replicas of both versions run side by side.

# Release go/openid v0.56.0

### added
- `DiscoveryDocument.EndSessionEndpoint`, and `EndSessionURL` on the client of a provider (OpenID Connect RP-Initiated
  Logout 1.0). A discovery document whose `end_session_endpoint` is no https URL is refused, as for its other endpoints.

# End of go/pdp

- go/pdp and its image `zero-pdp` were removed from the repository (TASK-535). The last version is `go/pdp/v0.24.0`;
  published tags and images stay available, without fixes. Its successor is zeta-authserver.
- `PEP_BACKEND=pdp` of go/pep/proxy is unchanged, but the repository has no end-to-end setup for it any more.
  TASK-536 decides about it.

# Release go/bpx509 v1.0.0

### added
- X.509 certificates with a key on brainpoolP256r1, P384r1 or P512r1, which `crypto/x509` refuses, and the three
  curves. The module holds public data only, so that a server which only verifies does not take the signing code of
  go/brainpool with it, nor name it in its go.mod. Standard library only (TASK-545).

# Release go/brainpool v1.6.0

### breaking
- Against v1.5.0: the package `private` is gone and its names are back in the root, as in v1.4.2. Replace the import
  of `brainpool/private` by `brainpool`, and `private.` by `brainpool.`. `CurveFromOID` is gone. v1.5.0 is retracted.

### changed
- Against v1.4.2: the API is the same. The curves and the certificate parser come from go/bpx509, with the same
  error texts.

# Release go/tipki v0.38.3

### changed
- go/bpx509 in place of go/brainpool, which tipki no longer requires. Its API is unchanged. Who takes a certificate
  from tipki and uses go/brainpool as well needs v1.6.0 of it: the curves of older versions are other values, and a
  key compares unequal.

# Release go/idpd v0.6.0

### breaking
- `SignWith` takes a `brainpool.SignFunc` of go/brainpool v1.6.0 again. A function literal passes as before.

# Release go/brainpool v1.5.0

### breaking
- The root package works on public data alone; what takes a private key is in `go/brainpool/private`, under the same
  names: `SignFunc`, `SignFuncPrivateKey`, `ECDH`, `GenerateKey`, `ParsePrivateKeyPEM`, `ParsePKCS8PrivateKey` and
  `ParseECPrivateKey`. To move, import `github.com/gematik/zero-lab/go/brainpool/private` and change the qualifier;
  signatures and behaviour are the same. The root cannot keep wrappers, as they would import the signing core again
  (TASK-537).
- `josebp`'s `JWTBuilder.Sign` takes a `private.SignFunc`. A function literal passes as before.
- This breaks the API within v1 on purpose: a v2 would have changed the import path for those who only verify, whose
  code compiles unchanged. go/idpd up to v0.4.1 does not compile with this version; take go/idpd v0.5.0 with it.

### added
- `CurveFromOID` in the root.

### changed
- A program that only verifies no longer builds `internal/bp256` and its generated fields: `go mod vendor` carries
  547 lines of the module instead of 5515. The core itself is unchanged.
- golang.org/x/crypto v0.62.0.

# Release go/idpd v0.5.0

### breaking
- `SignWith` takes a `private.SignFunc` of go/brainpool v1.5.0. A function literal passes as before (TASK-537).

# Release go/tipki v0.38.2

### changed
- go/brainpool v1.5.0: tipki no longer brings the Brainpool signing core into a program. Its API is unchanged
  (TASK-537).

Verified: `just check` in go/ is green but for the known go-jose v3 findings in zaddy (TASK-522), `mod-check`
once the pins were set; `api-lint` was not run, no contract changed. `just idpd-trust-test`,
`just idpd-trust-fetch-test` and `just idpd-smcb-test` passed against the reference environment on 2026-12-17.

# Release go/httpguard v0.5.0

### breaking
- `LimitDecision.SetHeaders` sets `RateLimit` and `RateLimit-Policy`, which gemSpec_ZETA 2.0.0_CC2 A_26668-03 has in
  place of the `X-Rate-Limit-Limit`, `-Remaining` and `-Reset` of A_26668-02; those are gone (TASK-542). `RateLimit`
  carries the parameters of draft-ietf-httpapi-ratelimit-headers up to -11 (`r`, `t`) and from -12 on (`a`, `w`), as
  the requirement names no version. `Retry-After` is as it was.
- Clients see the limiter's name in both headers, and `NewLimiter` refuses a name with anything but letters, digits,
  `-`, `_` and `.`. A limiter that is renamed for it starts its windows anew once.

### added
- `LimitDecision` has the limiter's `Name` and `Window`, and `ResetAfter`.

# Release go/kv v0.15.0

### breaking
- A `kv.Cursor` is a number and the ID of the event, no longer a number alone: `Number()` and `ID()` read it, the
  zero value is the place before the first event. Numbers are given again after a failover that lost writes or a
  restore, and a follower passed over the new events without noticing (TASK-533).
- `Feed.Follow` returns a `kv.Stream`: `Events()` is the channel of before, `Err()` says why it closed. `Follow`
  looks at the database before it returns, for at most `FirstLookTimeout`.

### added
- `ErrCursor`, with the causes `ErrRewound` (the database went back) and `ErrLapsed` (the events after the cursor
  are past their retention). `docs/hosts.md` says what a host does on them and after a restore.
- For backends: `Follower`, `Look`, `NewCursor`, `EventID`, `NewEventID`, `EventIDOf`; `kvtest.Rewound`.

# Release go/kv/postgres v0.18.0 and go/kv/mariadb v0.8.0

### breaking
- go/kv v0.15.0, with the interface above (TASK-533).
- `Open` needs the new schema steps: 6 on PostgreSQL, 5 and 6 on MariaDB. They add columns that may be NULL to
  `kv_feed` and `kv_topic` without rewriting them; replicas of the release before go on beside them. Beside events
  such a replica publishes, a database that went back shows by the numbers alone.

# Release go/kv/mariadb v0.7.1

### fixed
- What a transaction's function did after a statement that lost against another transaction took effect outside
  it: MariaDB had rolled the transaction back and committed each further statement by itself, and `Tx` could
  return nil although its first writes were gone. After an error of the database no further statement is sent, and
  `Tx` runs the function again or returns the error (TASK-543). Concerned are all versions with transactions up to
  v0.7.0, and only functions that do not return an error of `tx` at once. PostgreSQL is not concerned.

# Release go/kv/postgres v0.17.0

### changed
- A connection is made within `DefaultConnectTimeout`, 5 seconds, where there was no bound: the pool makes one
  under a context the caller's deadline does not end, so a dial to an address nobody answers at (the pod of a
  primary that was just removed) waited for the kernel's retries, two minutes, and held a place of the pool.
  Measured in zeta-pep-proxy: after a failover the pods served again after 133 seconds, and after 45 with the
  bound (TASK-540).

### added
- `WithConnectTimeout` and `WithPoolSize`: a host sets the size so that its pods times the pool stay below what
  the database allows; without it the driver's number stays, the larger of 4 and the CPUs (TASK-538, TASK-540).

# Release go/kv/mariadb v0.7.0

### changed
- The pool has a bound and keeps its connections: `DefaultPoolSize`, the larger of 4 and the CPUs of the
  machine, open at the most and as many kept while idle. It had no bound and kept two, so under load every
  further statement dialled and closed again: 16 stores at 300 inserts a second each made 55 000 connections
  and did not keep the rate (TASK-538). A deployment that counted on more connections per replica sets
  `WithPoolSize`.
- `Cleanup` deletes a thousand expired records at a time, found by the index on `expires_at`, each batch a
  transaction of its own, and the events of the feed the same way. One statement for everything expired held
  inserts up for seconds (TASK-539).
- A connection is made within `DefaultConnectTimeout`, 5 seconds: dial, TLS and login together (TASK-540).

### added
- `WithPoolSize` and `WithConnectTimeout` (TASK-538, TASK-540).

`go/kv/docs/hosts.md` has the pool and the time of a connection among what runs in the background.

Verified: `just check` in go/ is green but for the known go-jose v3 finding in zaddy (TASK-522);
`just kv-postgres-test`, `just kv-mariadb-test` and `just kv-e2e-test` passed.

# Release go/pep/proxy v0.8.0

### breaking
- On PostgreSQL the start fails when `synchronous_standby_names` is empty: a failover to an asynchronous standby
  may make a used code, refresh token or jti good again (servers.md rule 13). Configure a synchronous standby, or
  set `PEP_DATABASE_NO_SYNC_STANDBY_ACCEPTED=true` for a single node or a service that replicates synchronously
  below the database (TASK-531).
- The start fails when `synchronous_commit` is `off`, `local` or `remote_write` for the database's user; there is
  no exception (rule 11, TASK-530).
- `PGOPTIONS`, `PGTZ`, `PGAPPNAME` and the parameters of a service file no longer reach the connections. Set a
  `search_path` for the role or the database (TASK-530).

### changed
- go/kv/postgres v0.16.0, go/httpguard v0.4.0.

# Release go/kv/postgres v0.16.0

### breaking
- `Open` refuses the durable class with `ErrNoSyncStandby` when `synchronous_standby_names` is empty (servers.md
  rule 13). `WithNoSyncStandbyAccepted` opens it and logs the acceptance; a host gives its operator a setting for
  it. The setting is read at `Open` alone. The ephemeral class does not ask (TASK-531).
- `Open` refuses the durable class when `synchronous_commit` is weaker than `on`: `off`, `local` or
  `remote_write`. `on` and `remote_apply` are taken as they are (rule 11, TASK-530).
- A store, a bus and `OpenDB` take no session parameter from the environment or a service file: `PGOPTIONS` could
  switch off the flush of the durable class. A `search_path` is set for the role or the database (TASK-530).

`go/kv/docs/hosts.md` says what the database has to have, for PostgreSQL and MariaDB. go/pdp is frozen and not
released; on `main` it requires this version and reads `DATABASE_NO_SYNC_STANDBY_ACCEPTED`.

Verified: `just check` in go/ is green but for the known go-jose v3 finding in zaddy (TASK-522), govulncheck with
Go 1.27.5; `just kv-postgres-test` and `just kv-e2e-test` passed. The proxy's revocation test against Postgres is
broken since v0.7.0 and was not run as a proof (TASK-532).

# Release go/httpguard v0.4.0

### added
- A rate limit per client address or identity, counted by all replicas of a server together (server rules 2
  and 3, gemSpec_ZETA A_26668-02, A_30224, A_30225 and A_30510), in package httpguard (TASK-524). `NewLimiter` makes a `Limiter` of a
  `Limit` (`ParseLimit("120/1m")`), a `LimitStore` of the caller's and a clock; `Limiter.Allow` gives a
  `LimitDecision` with limit, remaining, reset, Retry-After, the first refusal of a window and whether the
  store answered. `LimitDecision.SetHeaders` sets `X-Rate-Limit-Limit`, `-Remaining`, `-Reset` and
  `Retry-After`.
- Windows are fixed and the same for every replica. A replica takes a share of a tenth of the limit from the
  store and counts it from memory, so a request within the limit costs a tenth of a round trip and one over it
  none. More than the limit never passes; without the store a replica counts for itself. A limiter remembers at
  most 100 000 keys. Users: zeta-authserver and zeta-pep-proxy.
- Fuzz targets `FuzzLimiter` and `FuzzParseLimit`.

Verified: `just check` in go/ is green but for the known go-jose v3 finding in zaddy (TASK-522);
`go test -race` passed, and the two fuzz targets ran without a finding.

# Release go/httpguard v0.3.0

### added
- `Proxies`, read by `ParseProxies`, names the trusted proxies. `Client` finds the client's address behind
  them: it reads `Forwarded` and `X-Forwarded-For` from the right and takes the nearest address that is no
  trusted proxy; what a client wrote itself is not read (A_28440, RFC 7239 section 8.1). When the headers
  disagree it gives the peer and says so in `HeadersDisagree`; `MissingProxy` names a trusted proxy that
  added nothing (A_28828). At most 32 entries per header are read (TASK-510).
- `AppendForwarded` appends the proxy's own `Forwarded` element and keeps the others (A_28439).
- Fuzz targets `FuzzClient` and `FuzzAppendForwarded`.

### changed
- `path.go` and `request.go` become `httpguard.go`. The API is unchanged. The fuzz targets of `HasPrefix`
  and `Value` are gone, as neither is a parser; table tests keep both.

Verified: `just check` in go/ is green but for the known go-jose v3 finding in zaddy (TASK-522);
`just fuzz 30` passed over the five targets of the module and `go test -race` passed.

# Release go/hcsl v0.1.0

### added
- A new module for gematik's Hash based Certificate Status List, gemF_HCSL 1.0.0. It covers the format alone,
  uses the standard library only and does no I/O (TASK-508).
- The negative list (`hnl1`): `New` makes it, `Sign` signs it with ECDSA on P-256, an HSM's key included,
  `Parse` reads it and `Verify` checks both signatures, over header and body and over header and the root over
  neighbours. `Contains` answers for a shortened hash. It answers true on what is no list, so a certificate
  counts as revoked (A_28958).
- The delta between two lists: `Delta` makes it and `Apply` applies it, refusing a delta of another list.
  `Name` and `DeltaName` give the names of the files.
- `TRACEABILITY.md` lists all 36 requirements of gemF_HCSL 1.0.0. The module keeps 10, each proved by a test
  named after it; the other 26 are listed with the reason, among them the positive list (`hpl1`), the CBOR
  documents, the issuer's schedule and the client's fetching and clock. `TestTraceability` keeps the table and
  the tests in step. The fuzz targets are `FuzzParse` and `FuzzApply`.
- go/ gains `just fuzz [seconds]`, which runs every fuzz target of every module, or of `GO_MODULES`.

Verified: `just check` in go/ is green but for the known go-jose v3 finding in zaddy (TASK-522), and
`just fuzz 5` passed over all 82 targets. The module has no gated suite.

# Release 2026-12-11: go/brainpool v1.4.2, go/egress v0.3.1, go/pkcs12 v1.0.0-rc.6, go/kv/postgres v0.15.1, go/pep v0.30.1, go/metsubushi v0.3.3, go/tipki v0.38.1, go/idpd v0.4.1, go/pep/proxy v0.7.1, go/epa v0.31.1, go/zaddy v2.11.9-zero.3, go/kv/mariadb v0.6.2, go/oidftest v0.2.1

Patch releases: every dependency at its latest compatible version, built with Go 1.27.5, whose standard library
fixes GO-2026-7038, GO-2026-7049, GO-2026-7051 and GO-2026-7052 (TASK-521, TASK-523). No API or behaviour
changes. go/pdp stays frozen; go/hsm and go/kv changed only in tests or their submodules. Verified: `just check`
in go/ but for govulncheck's finding of go-jose v3 in zaddy, which has no fix and waits on Caddy (TASK-522,
accepted by the maintainer); `just kv-postgres-test`, `just kv-e2e-test` (Postgres, MariaDB and a Galera
cluster) and the offline cases of `just oidf-test` passed. The live `TestFederation` of `oidf-test`,
`idpd-smcb-test`, `idpd-trust-test`, `idpd-trust-fetch-test`, `epa-connect-test` and `epa-entitle-test` need
the reference environment or a real SMC-B and were waived by the maintainer for this release.

- go/brainpool v1.4.2, go/egress v0.3.1, go/pkcs12 v1.0.0-rc.6: golang.org/x/crypto v0.61.0.
- go/kv/postgres v0.15.1, go/tipki v0.38.1, go/idpd v0.4.1: indirect dependencies at their latest versions;
  the in-repo modules at their new tags.
- go/pep v0.30.1: go/dpop v1.0.0-beta.5.
- go/pep/proxy v0.7.1, go/epa v0.31.1: go/egress v0.3.1 and the in-repo modules at their new tags,
  golang.org/x/text v0.45.0; the images on golang:1.27-trixie (Go 1.27.5).
- go/metsubushi v0.3.3: the image on Go 1.27.5.
- go/kv/mariadb v0.6.2: tidy; the indirect requirements go-sql-driver/mysql v1.11.0 asks for.
- go/oidftest v0.2.1: go/egress v0.3.1.
- go/zaddy v2.11.9-zero.3: still Caddy 2.11.9; go/egress v0.3.1, go/dpop v1.0.0-beta.5, golang.org/x/net
  v0.64.0 and later, OpenTelemetry 1.48.0 and google/certificate-transparency-go v1.5.0, which drops
  prometheus/prometheus, etcd and opencensus from the graph. quic-go stays at v0.63.0 and go.step.sm/crypto at
  v0.91.0, the versions Caddy 2.11.9 and smallstep/certificates v0.30.2 build with. The image on Go 1.27.5.

# Release go/oidftest v0.2.0

### added
- `Standalone`: the test federation outside a test, on the caller's TLS server under a public https URL, a host
  name for a relying party under go/egress's web profile (TLSV-024) or an IP address for clients that verify one;
  `Federation.Handler`, `Federation.Register` returning an error, `StandaloneConfig.MasterKey` for a stable
  trust anchor (TASK-520).
- `WithOnDemandOnboarding`: the master onboards a listed relying party the first time it is asked about it,
  fetching its entity configuration, as `RegisterRelyingParty` does with a statement in the test.
- `cmd/oidftest-server` and the TEST-ONLY image `zero-oidftest` (`just docker-build oidftest`): the
  federation for test clusters, configured by `OIDFTEST_*`. Its server certificate is the deployment's, or
  issued for the public host (a DNS or an IP name) by a given CA or one generated at start, 90 days, issued
  again before it ends;
  the CA and the master's public key are written out for the relying parties. Verified: a relying party of
  go/oidf over go/egress's web profile logs in through it, onboarded on demand.

### changed
- New keeps its API; a federation no longer needs a `testing.TB` inside, it reports through the test or a
  logger.

# Release go/kv/mariadb v0.6.1

### changed
- go-sql-driver/mysql v1.11.0 (was v1.10.2), for zeta-authserver-go (TASK-518). It brings
  github.com/klauspost/compress for the protocol's compression, with unsafe and amd64 assembly,
  approved by the maintainer. No change to kv/mariadb's API or schema. Verified: `just kv-mariadb-test`
  (MariaDB 10.11 and 12.3, Galera, pods) and golangci-lint, modernize and the tests of kv/mariadb, pdp
  and pep/proxy.

# Release go/hsm v0.1.0

### added
- A new module, replacing go/hsmproxy (TASK-506): the client of rust/ti-hsm-sidecar, which serves
  gematik's HSM proxy interface (gemSpec_ZETA A_28829) in the HTTP mapping hsm-proxy.proto declares
  (TASK-511). `New`, `Wrap`, `Unwrap`, `Signer` and `Health` as in go/hsmproxy, on net/http and
  encoding/json/v2 alone, with no requirement in go.mod.
- `Config` takes a URL: `unix:///path`, `https://host:port`, or `http://host:port` with
  `PlaintextAccepted`; over TCP the caller's `*http.Client`. Redirects are refused, key_ids are checked
  before a request is sent, answers are bounded to 1 MiB; a refusal is an `*Error` with the HTTP status,
  the code and the message.

### removed
- go/hsmproxy, the gRPC client: the sidecar no longer serves gRPC. The tag go/hsmproxy/v0.1.0 stays.

# Release go/egress v0.3.0

go/egress reduced to what its hosts and the rules need (TASK-503). No rule of the web profile, of revocation, of
redirects or of the forward proxy changed, and zero-epa, zero-pep-proxy, zero-pdp, zaddy and idpd build unchanged.
Verified: `just check-changed` in go/.

### removed
- The forward proxy's own API: `Proxy`, `ProxyFromEnv`, `ProxyFromHost`, `ParseProxyCredentials`, `ErrProxy` and
  `Options.Proxy`. `OptionsFromHost` is the one source of a proxy (servers.md rule 30), and `Options` reports it.
- `RevocationTimeoutsFromHost`, `MaxRevocationTimeout` and `LogVerdicts`, which `OptionsFromHost` applies; the
  defaults and limits `DefaultOCSPTimeout`, `DefaultCRLTimeout`, `DefaultCacheSize`, `DefaultMaxOCSPBytes`,
  `DefaultMaxCRLBytes`, `MaxValidity` and `MaxStatusReuse`, which are the profile's and now constants inside.
- `Options.CacheSize`: a verifier keeps up to 1024 accepted verdicts.
- `WebCheck.Verify`: `WebVerifier.Verify` is the one entry point that returns a verdict with its warnings.
- `Offline` and `ErrOffline`: a nil `Fetcher` is a verifier without revocation sources.
- `HTTPFetcher` with its fields: `NewHTTPFetcher` returns a `Fetcher` with the limits of 64 KiB and 16 MiB.
- `ErrPlainHTTP`, `ErrRedirected` and `RefusedError`: the errors keep their messages, no caller told them apart.

### changed
- `OptionsFromHost` refuses a nil environment, file reader or logger instead of failing in a handshake.
- `NewWebVerifier` with a nil check trusts no root instead of failing.
- An OCSP response's certHash extension is no longer checked: the TI adds it, the web profile does not ask for
  it (TLSV-044), and the CertID already names the certificate.
- The web profile no longer caps a server certificate's validity period: TLSV-045 is withdrawn from
  spec/pki-validation, with the code `validity_too_long` and the corpus case `web-long` (TASK-505). No gematik
  requirement asks for the cap; the CA/Browser Forum's is the issuing CA's to keep. rust/ti-tls and the schema
  of `ti pki verify tls-server` drop the code alike.
- A certificate of a web path is held to the same signature allowlist as OCSP responses and CRLs (RSA and
  ECDSA with SHA-2) instead of a list of weak OIDs, which missed the ISO SHA-1 with RSA and DSA with SHA-1
  OIDs a platform verifier may still accept (TASK-507).

# Release go/dpop v1.0.0-beta.5

### added
- `Error.Check` names the check that refused a request (`CheckForm`, `CheckSignature`, `CheckHTM`, `CheckHTU`,
  `CheckNonce`, `CheckAge`, `CheckBinding`, `CheckReplay`), with values stable across releases, so a PEP can
  answer a wrong htu with 403 and every other fault with 401 (gemSpec_ZETA A_29676) without reading the
  description (TASK-500).
- `Request.URI` says that dot segments are removed on both sides before the comparison, and what a server
  that hands the path on as it was sent owes.

# Release go/hsmproxy v0.1.0

### added
- A new module: a client of gematik's HSM proxy interface (gemSpec_ZETA A_28829) as rust/ti-hsm-proxy
  serves it. `Wrap` and `Unwrap` have the shapes of a keychain's wrapper and unwrapper (AES-256-GCM with
  associated data), `Signer` returns a `crypto.Signer` for an ECDSA key on P-256 or P-384 whose
  signatures are DER and verified against the key before they are returned, and `Health` asks the proxy.
- The connection follows servers.md rule 29: a Unix socket, TLS, mTLS by which the proxy tells callers
  apart (A_28830), and plaintext TCP only on loopback or with `PlaintextAccepted`. A refusal is an `Error`
  that names the operation and the key_id, never the data.
- Requires google.golang.org/grpc, an exception to the standard-library rule for library modules.

# Release go/otlp v0.1.0

### added
- A new module: a server's spans, log records and metrics go to an OpenTelemetry collector over OTLP/HTTP JSON,
  on the standard library. `New(Config)` starts the exporter, and `ConfigFromHost` reads `<PREFIX>_OTLP_URL` and
  its TLS files. The URL is checked at start by servers.md rule 29: https with a CA; http only on a loopback
  address or with `<PREFIX>_OTLP_PLAINTEXT_ACCEPTED=true`. Without a URL there is no exporter, and every call on
  the nil exporter does nothing.
- `Handler(next)` writes each record through the command's handler and also exports it, with its trace and span.
  An `event.name` attribute (`Event`) becomes the record's `eventName`.
- `Start`, `Middleware`, `Extract` and `Inject` carry W3C trace context. `Counter`, `Gauge` and `Histogram` are
  cumulative, with at most `MaxSeries` attribute sets per instrument and an overflow series past that.
- Bounded queues drop and count what does not fit (`Stats`, `otlp.exporter.dropped`), so recording never waits.
  `Shutdown(ctx)` sends what is queued within the grace period. Verified against otelcol-contrib 0.166.0 with
  `just otlp-collector-test` (TASK-497).

# Release 2026-12-04: go/kv v0.14.0, go/kv/postgres v0.15.0, go/kv/mariadb v0.6.0, go/tipki v0.38.0, go/idpd v0.4.0, go/pep v0.30.0, go/pep/proxy v0.7.0, go/zaddy v2.11.9-zero.2, go/epa v0.31.0

Every Go module with changes since its tag, except go/pdp, which is frozen and changed only in its image, its
documents and its requirements. The OCSP time window follows the certificate: A_23225 for every certificate but
QES (TASK-495). Postgres keeps one index over the keys and MariaDB Galera loses no update (TASK-485, TASK-487).
Secret files are checked at start (servers.md rule 27, TASK-446). Verified on main: `just check` in go/ and
rust/ on the merge of TASK-495, which includes govulncheck; `just oidf-test`, `just kv-postgres-test` (Postgres 18 without and with TLS), `just kv-mariadb-test` (MariaDB 10.11 and 12.3, one with TLS, and a Galera cluster of three writing nodes) and `just kv-e2e-test` (pods as processes against Postgres, MariaDB and Galera) passed. `oidf-test` ran its offline cases;
its live `TestFederation`, `idpd-smcb-test`, `idpd-trust-test`, `idpd-trust-fetch-test`, `epa-connect-test` and
`epa-entitle-test` need the reference environment or a real SMC-B and were waived by the maintainer for this
release.

# Release go/kv v0.14.0

### added
- `Wrapper` and `Extend(ctx, file, purpose, kekID, activeFrom, names, wrapper)`: a keychain entry is wrapped by
  any key service, an HSM's included, that encrypts with AES-256-GCM under `kekID` and returns IV, ciphertext and
  tag. `LocalKEK` is a `Wrapper`, and `LocalKEK.Extend` makes the same files as before (TASK-451).
- `kv/kvtest`: a contract case for a prefix that ends in U+10FFFF and for the empty prefix, which have no plain
  successor (TASK-486).

### changed
- `LoadKeyring` refuses a key file that group or others can write and warns about one others can read, naming
  the file and its mode, never its content (servers.md rule 27, TASK-446).

# Release go/kv/postgres v0.15.0

### changed
- Schema step 5 puts the key column of `kv` and `kv_cache` in the collation `C` and drops the second indexes of
  steps 2 and 4: the primary key alone serves a prefix and a walk in order, without a sort, on a database of any
  collation. The step waits for its lock at most 5 s and analyzes both tables again. It is an expand step: run the
  migration before a pod of this release serves (TASK-485).
- A prefix is read as `key >= prefix AND key < successor`, also under a generic plan, and the empty prefix reads
  the primary key in order (TASK-486).
- go/kv v0.14.0.

# Release go/kv/mariadb v0.6.0

### fixed
- On a Galera cluster a locking read sent as a prepared statement did not protect its row against a write
  through another node, and an increment could be lost. `Tx.Get` and `Swap` now send their locking read as text,
  the key as a hex literal; every other statement keeps server-side parameters. The upstream report is TASK-488
  (TASK-487).

### changed
- A prefix is read up to its byte successor, the empty prefix included (TASK-486).
- go/kv v0.14.0.

# Release go/tipki v0.38.0

### breaking
- The certificate decides the OCSP time rule (spec/pki-path OCSP-006, TASK-495): A_23225, `producedAt` at most an
  hour old and five minutes ahead, for every certificate but QES, the TSL signer's status and TLS servers
  included; GS-A_5215, 37.5 s, for `C.CH.QES` and `C.HP.QES`. `TimeRuleFor(cert)` and `TimeRuleForType` give the
  rule; `TimeRuleA23225` is the zero value. `OCSPChecker.TimeRule`, `ProfileRevocationChecker` with `CheckFor`,
  `Validator.OCSPTimeRule`, `OCSPTimeRule(t)` and `TimeRuleUnset` are removed. `NewResponseCheck` is A_23225's
  check.
- `RevocationResult.Aged` and the warning `ocsp_response_old` (VALID-010) come only under GS-A_5215, for a QES
  certificate's response accepted under a raised maximum age.

# Release go/idpd v0.4.0

### changed
- The `Authenticator` fetches the challenge only from the origin of the signed `authorization_endpoint` of the
  IDP-Dienst (TASK-372).
- Errors name no certificate, TSL value or key attribute; registered OAuth error codes are named (TASK-363).
- tipki/fetch and idpd log to the host's logger only (TASK-373, TASK-374); a self-verifying fetch (the TSL,
  OCSP) is marked by a function the host passes, so idpd does not import go/egress (TASK-408).
- go/tipki v0.38.0.

# Release go/pep v0.30.0

### added
- `ZETAUserInfo` and `ZETAClientData` build the headers `zeta-user-info` and `zeta-client-data` of A_26589-01 and
  A_26590-02 from the verified token, as Base64-URL JSON, after gemSpec_ZETA 2.0.0 and the schemas of ZETA
  release 2.0.0-1 (birthdate, platform `other`) (TASK-378).
- `AuthorizationServerKeys` reads an authorization server's RFC 8414 metadata and key set over the host's client;
  `NewProtectedResourceMetadataHandler` serves the document of RFC 9728. Every 401 names `resource_metadata`
  (TASK-379).
- `SessionRevocations`: `EnforcerSessionCookie` denies a revoked session, a failing check and a PEP without
  revocations (`Builder.WithSessionRevocations`, TASK-313).

### changed
- Claims an enforcer sets inside `all_of` or `any_of` reach the handler after the policy; a denied `any_of`
  branch leaves none behind (TASK-378).
- Every access token names the resource and says by its `typ` that it is one (TASK-366).
- Keys are refreshed in the background only, never on the request path; a token naming a key the set does not
  hold is refused until the refresh brings it (servers.md rule 8, TASK-379).
- A secret file that group or others can write is refused, one others can read is warned about (rule 27,
  TASK-446). Errors name no certificate or key attribute (TASK-363).

# Release go/pep/proxy v0.7.0

### breaking
- `PEP_LISTEN_URL` is the listener (servers.md rule 29), with `PEP_LISTEN_TLS_*` or
  `PEP_LISTEN_PLAINTEXT_ACCEPTED`; `PEP_ADDR` stops the start (TASK-384, TASK-385).
- `PEP_DATABASE_URL` is the database's address alone, with `PEP_DATABASE_USER` and `PEP_DATABASE_PASSWORD_PATH`;
  the connection is TLS (`PEP_DATABASE_TLS_CA_PATH`) unless `PEP_DATABASE_PLAINTEXT_ACCEPTED` accepts plaintext.
  `DATABASE_URL` stops the start (TASK-386, TASK-441, TASK-447).
- The schema is applied by a migration job (`zero-pep-proxy migrate`) or with `PEP_DATABASE_MIGRATE=true`, no
  longer by default (TASK-442).

### added
- A forward proxy from `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`, its credentials from
  `PEP_EGRESS_PROXY_CREDENTIALS_PATH`; `PEP_EGRESS_OCSP_TIMEOUT` and `PEP_EGRESS_CRL_TIMEOUT` (TASK-407, TASK-473).
- Session revocations shared between replicas through kv/revoked (TASK-313).
- The image for linux/amd64 and linux/arm64, on scratch, under any UID with group 0, working in
  `/etc/zero-pep-proxy` (TASK-479, TASK-440, TASK-445).

### changed
- Sign-out and the start of a login resist cross-site requests (TASK-368); a login state is taken in one store
  operation (TASK-390).
- Outbound connections through go/egress (TASK-408); idpd logs to the host's logger (TASK-373, TASK-374).
- A secret file that group or others can write stops the start, one others can read is warned about (rule 27,
  TASK-446).
- go/kv v0.14.0, go/kv/postgres v0.15.0, go/pep v0.30.0, go/idpd v0.4.0, go/tipki v0.38.0.

# Release go/zaddy v2.11.9-zero.2

### breaking
- zaddy keeps no database and no session revocations: a `SessionCookie` policy and the revocations' settings stop
  the start (TASK-443).
- The client's `zeta-*` headers of A_25669-01 are removed from every request; `enforce_policy` takes
  `zeta_user_info` and `zeta_client_data`, and a token without the claims a configured header needs is refused
  with 403 (TASK-378).

### added
- `protected_resource_metadata` serves RFC 9728's document, with `scopes_supported` and `metadata_member`;
  without `jwks_path` the keys come from the authorization server's RFC 8414 metadata, read at start and every
  15 minutes in the background (TASK-379).
- `egress_ocsp_timeout` and `egress_crl_timeout` (TASK-473).
- The zero-caddy image for linux/amd64 and linux/arm64, on scratch, under any UID with group 0 (TASK-479,
  TASK-440).

### changed
- A secret file that group or others can write stops the start, one others can read is warned about (rule 27,
  TASK-446).
- go/pep v0.30.0.

# Release go/epa v0.31.0

### changed
- `x-useragent` stays within A_22470-06: a pre-release version such as `0.29.1-dev.81e086a` is sent as
  `0.29.1-dev` (TASK-474).
- The image is built on Debian 13 onto scratch and runs under any UID with group 0 (TASK-479). It carries ti
  0.6.5 as before; ti's check of the challenge's origin (TASK-372) comes with ti-cli 0.7.0.
- OCSP responses are judged by A_23225 (tipki v0.38.0).

# Release go/metsubushi v0.3.2

### changed
- The image is one index of linux/amd64 and linux/arm64, so it also runs on arm64 nodes such as k3s on Apple
  silicon; Go cross-compiles for each platform onto scratch, no emulator (TASK-440). The program is that of
  0.3.1.

### verified
- Both platforms built into one index; the arm64 image runs on an arm64 node and answers `GET /`. The full
  `just check` in go/ on the merge before.

# Release go/epa v0.30.0

zero-epa gives up on an unreachable Aktensystem after its own connect timeout and answers a record search as soon
as one provider has the record (TASK-470, TASK-471); the TLS of the Aktensysteme and of the internet hosts logs
its refusals and warnings, and the revocation timeouts of the internet hosts are configurable (TASK-472,
TASK-473). The image carries ti 0.6.5 as before. Verified: `just check-changed` in go/ on each change, and the
tests of epa, egress and tipki after the merges on main. The gated suites `epa-connect-test` and
`epa-entitle-test` were waived by the maintainer for this release.

### added
- `connect_timeout` (default 3 s, not longer than `timeout`) bounds the TCP connection to an Aktensystem, so one
  whose packets are dropped is given up long before `timeout`, which still bounds the whole answer (TASK-470).
- `EPA_EGRESS_OCSP_TIMEOUT` and `EPA_EGRESS_CRL_TIMEOUT` set how long a handshake to an internet host (the TSL's)
  waits for its OCSP responders and its CRL, each a duration up to `30s` (defaults `3s` and `5s`); the options in
  effect are logged at start as `egress` (TASK-473).

### changed
- A record search answers as soon as one provider reports the record; the insurant info lists a provider it did
  not wait for with `"skipped": true`, which the portal shows as "nicht abgewartet". Without the record the search
  still waits for every provider (TASK-471).
- An Aktensystem refused under the ti profile, and one accepted with a warning, are logged at Warn with host and
  code (`titls: server refused`); likewise an internet host (`egress: server refused`, `egress: server accepted
  with warnings`, `revocation_unavailable` among them) (TASK-472, TASK-473).
- The OCSP queries of a handshake to an Aktensystem end after 5 s (tipki v0.37.0), so a silent responder refuses
  with `ocsp_unavailable` instead of a handshake timeout; OCSP fetches follow no redirect (TASK-472).
- go/egress v0.2.0 and tipki v0.37.0.

# Release go/egress v0.2.0

What a host needs to configure go/egress and to see its verdicts (TASK-473). Verified: `just check` across all Go
modules on the change, `just check-changed` after the review fixes.

### added
- `OptionsFromHost(getenv, readFile, names, logger)` builds a host's options: the forward proxy of
  `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` with its credentials file, the revocation timeouts, and
  `LogVerdicts` as `Observe`. `HostVariables("PEP")` names `PEP_EGRESS_PROXY_CREDENTIALS_PATH`,
  `PEP_EGRESS_OCSP_TIMEOUT` and `PEP_EGRESS_CRL_TIMEOUT`; `HostNames` takes a host's own names.
- `RevocationTimeoutsFromHost`: Go durations within (0, `MaxRevocationTimeout`], 30 s; another value is refused
  with the variable's name.
- `LogVerdicts(logger)`: a refused server and one accepted with warnings at Warn with host, code, warnings and
  detail, an accepted one at Debug; never certificate contents (servers.md rule 14).
- `Options` is a `slog.LogValuer`: the proxy without its credentials and the timeouts in effect, for the start
  report (servers.md rule 7).

### changed
- `NewClient` refuses a request timeout that does not exceed `OCSPTimeout` plus `CRLTimeout`, which would end
  every request to a server with a silent responder before the profile's verdict.

# Release go/tipki v0.37.0

Profiles for ZETA's C.FD.SIG signers and the question whether a type admits a role (TASK-476), for the policy
engine of zeta-authserver-go and for ehca's creation profiles; titls with the fixes of its review. Verified: `just check-changed` in go/ and rust/,
and the corpora of `spec/pki-profiles` and `spec/pki-path` that ti-pki writes; tipki has no gated suite of its own.

### added
- `CertificateType.AdmitsRole`: a baseline role of the type, or a technical role whose gemSpec_OID entry names
  the type (GS-A_4446, PROF-021). The corpus lists the roles each type admits.
- `ProfileZetaPolApprovSig` (`zeta-pol-approv-sig`) and `ProfileZetaPolAuthorSig` (`zeta-pol-author-sig`), the
  release and the author signer of a ZETA policy bundle (gemSpec_ZETA A_28832), and `ProfileZetaOCISig`
  (`zeta-oci-sig`), gematik's signer of ZETA's OCI images (A_29739): C.FD.SIG with `oid_zeta-pol-approv`,
  `oid_zeta-pol-author` and `oid_zeta-oci`, revocation hard-fail. `SelectForCert` picks each for a certificate
  asserting its role; a C.FD.SIG without one of the four roles is still unclaimed.
- titls: `Options.Observe` hears every verdict of a handshake, and `LogVerdicts` logs them for the host
  (servers.md rule 14): a refused server and one accepted with warnings at Warn, never certificate contents.

### changed
- titls: the OCSP queries of a handshake end after `Options.RevocationTimeout`, 5 s by default
  (`DefaultRevocationTimeout`, gemSpec_Perf A_26536), below net/http's 10 s TLS handshake timeout, so a silent
  responder refuses with `ocsp_unavailable` rather than a handshake timeout.
- titls: `HTTPFetcher` follows no redirect (servers.md rules 2 and 30).

# Release go/egress v0.1.0

The first tagged version of go/egress: a server's connections to the internet, under the `web` TLS profile of
`spec/pki-validation`, through an egress client that goes out over https, and over plain http only for data that
proves itself (servers.md rule 30). Until now its consumers pinned pseudo-versions of main. This version carries the
fixes of the security review of 2026-12-01.

### security
- The revocation fetches follow no redirect, whatever the host's client does, and a request of the egress client
  marked `SelfVerifying` is not redirected (`ErrRedirected`). Before, a responder's network or the forward proxy
  could answer an OCSP or CRL fetch with a 307 to loopback and have it sent there with its method and body, a
  sidecar's admin port among the targets (servers.md rule 2, TASK-466).
- An OCSP response counts only when its CertID names the server's issuer by name and key hash, not by serial
  alone; one without `nextUpdate` counts for 24 hours after its `thisUpdate` and its verdict is reused no longer;
  a delegated responder's key is held to TLSV-042, so an RSA-1024 delegate gives no status (TLSV-044, TASK-467).

### changed
- `Options.RevocationTimeout` is replaced by `OCSPTimeout` (default 3 s, Firefox's soft-fail timeout) and
  `CRLTimeout` (default 5 s): each source has its own share of a handshake, so a responder that never answers
  leaves the CRL its time. `NewTransport`'s TLS handshake timeout is net/http's 10 s plus both, so revocation ends
  in the profile's verdict, not in a handshake timeout (TASK-468).

### added
- `Options.Observe` hears the host and the verdict of every handshake the profile judges, accepted or refused,
  reused verdicts included, so that a host logs and counts `revocation_unavailable` and `key_phased_out`
  (servers.md rule 14, TASK-469). zero-epa, zero-pep-proxy, zero-pdp and zaddy do not use it yet.

# Release go/epa v0.29.0

zero-epa's check of the TI services shows what an ePA client needs, the TI VPN first (TASK-464); the image carries
ti 0.6.5. Since v0.28.0 the proxy also frames, bounds and checks what it forwards (servers.md rule 28), reaches the
internet through go/egress, behind a forward proxy if one is configured, and judges OCSP responses by tipki v0.36.0.
Verified: `just check` across all Go modules on 822fa47c, `just check-changed` for epa on this change, and
`TestBinaryVersion` against ti 0.6.5. The gated suites
`epa-connect-test` and `epa-entitle-test` were waived by the maintainer for this release.

### changed
- The TI services on the first page and in `GET /api/probe` are the TI 1.0 services over the TI VPN (IDP-Dienst,
  E-Rezept, both Aktensysteme), and on the internet the IDP-Dienst and PoPP; TI 2.0's FHIR-Directory, service
  discovery and VSDM are no longer shown, and the counts are those of what is shown. A TI VPN that does not answer
  is shown in red as "TI-VPN nicht erreichbar" (TASK-464).
- The image carries ti 0.6.5 (was 0.5.0), pinned by the hash of the release's `SHA256SUMS`. A VAU certificate
  checked offline now has the warning `revocation_not_checked` in the log; the verdict is unchanged.
- OCSP responses in ti and tipki are judged by GS-A_5215's 37.5 s again (tipki v0.36.0, TASK-462).
- Routes take their declared methods only (405 with `Allow`), the path is checked as received and forwarded
  escaped, the query is parsed strictly and repeated parameters get 400, the insurant's VAU route checks the KVNR,
  and only an allowlist of response headers is relayed (TASK-356).
- zero-epa bounds headers, reads, writes and idle connections, checks Host against the configured hosts (default:
  the loopback names of the listen port) and the path before the router, and bounds forwarded bodies by
  `max_request_bytes` (default one 25 MiB document as base64 plus 1 MiB) before a session is opened; the
  Aktensystem client follows no redirects (TASK-357).
- A forwarded request is framed by its body's length inside the VAU; one without a known length is refused
  (`vau.ErrRequestFraming`), hop-by-hop headers are dropped (TASK-355).
- Outbound connections to the internet use go/egress (TASK-408); `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` set a
  forward proxy, its credentials from the file named by `EPA_EGRESS_PROXY_CREDENTIALS_PATH` (TASK-407).

# Release go/tipki v0.36.0

Every fetched OCSP response is judged by GS-A_5215 again, as before v0.34.0, until gematik's PKI team says whether
A_23225's window applies to fresh responses or only to cached ones (TASK-461, TASK-462). Soft-fail is
TOLERATE_OCSP_FAILURE of TUC_PKI_018: it tolerates only a check that could not be carried out. Verified: `just
check` across all Go modules and the corpora of `spec/pki-path` that ti-pki writes; tipki has no gated suite of
its own.

### changed
- `producedAt`, `thisUpdate` and `nextUpdate` are judged within GS-A_5215's 37.5 s for every certificate;
  `DefaultMaxResponseAge` is `DefaultClockTolerance` again. A result is reused at most until the response's
  `nextUpdate`, as before v0.34.0.
- Under soft-fail an answer of `unknown` is an error, not a warning: TUC_PKI_018 step 7 refuses it whatever the
  parameter (VALID-009 of `spec/pki-path`). An unreachable responder stays a warning.

### removed
- `TimeRule`, `RuleByCertificate`, `RuleGSA5215` and `ResponseCheck.Rule`, `ResponseFutureTolerance` and
  `OCSPCacheSweep`, the A_23225 rule of v0.34.0. TASK-460 brings it back per profile once TASK-461 is answered.

# Release go/tipki v0.35.0

A Go producer writes the TI trust bundle itself, in place of the `ti` binary's `ti pki trust export` (TASK-455,
asked by zeta-authserver-go for zeta-admin-tools). Verified: `just check` across all Go modules and Rust, and
ti-pki reading every bundle tipki writes (`spec/pki-path/testdata/bundle-go.json`); tipki has no gated suite
of its own.

### added
- `Bundle.Encode` writes a bundle in format 2 as ti pki trust export does, which `ParseBundle`, `bundlefile`
  and ti-pki read back; `FetchedAt` is written in whole seconds and stands for every part. A bundle without
  roots, a list, its detached signature or a fetch time is not written.
- `fetch.Fetch` downloads and verifies an environment's material once, with the checks of `fetch.New` and
  over the host's `*http.Client` (`WithSelfVerifying` for an egress client), and returns the verified
  `Bundle`, labelled with the environment and the fetch time. Nothing keeps running after it.

# Release go/tipki v0.34.0

A fetched OCSP response about a nonQES certificate is judged by gemSpec_PKI A_23225, not GS-A_5215 (TASK-448,
OCSP-006 of `spec/pki-path`). Found on zeta-go.t20r.cloud, where a reference responder whose clock lagged about
50 s made every SMC-B unknown for ten minutes. Verified: `just check` across all Go modules and the corpus of
`spec/pki-path` that ti-pki writes; tipki has no gated suite of its own.

### changed
- A nonQES certificate's response counts while its `producedAt` lies at most an hour in the past
  (`DefaultMaxResponseAge`, was 37.5 s) and at most five minutes in the future (`ResponseFutureTolerance`);
  `thisUpdate` and `nextUpdate` are not looked at. A QES certificate's (`C.CH.QES`, `C.HP.QES`) keeps GS-A_5215's
  37.5 s on every side. A refusal names the rule and its limit.
- `ResponseCheck.Rule` (`RuleByCertificate`, the default, or `RuleGSA5215`) names GS-A_5215 where a
  specification keeps it, with `MaxResponseAge` as its maximum age: `ServerCheck`'s stapled answers
  (TUC_PKI_018) and the supplied TSL signer status (TSLDET-020) do.
- `OCSPChecker` reuses a nonQES certificate's good and revoked results until `producedAt` plus `MaxResponseAge`,
  past `nextUpdate`, and asks no responder meanwhile (A_23225); `CacheTTL` bounds only a QES certificate's.
  Unknown results stay uncached, a documented departure from A_23225. Results that ended are dropped at most
  `OCSPCacheSweep` (an hour) after, while the checker is asked.

# Release 2026-11-27: go/kv v0.13.0, go/kv/postgres v0.14.0, go/kv/mariadb v0.5.0

The connection to the database is protected as every other connection of a server: TLS unless the operator
accepted plaintext (TASK-441; servers.md rule 29). The hosts of this repository no longer change their schema
by default (TASK-442), and zaddy keeps no database. Tests of a deployment with several pods found three defects,
fixed here. Verified on the release branch: `just check` across all Go modules passed; `just kv-postgres-test`
(Postgres 18 without and with TLS), `just kv-mariadb-test` (MariaDB 10.11 and 12.3, one with TLS, and a Galera
cluster of three writing nodes) and `just kv-e2e-test` (pods as processes against Postgres, MariaDB and Galera)
passed.

# Release go/kv v0.13.0

### added
- `kv/kvtest`: suites of a deployment with several pods (`StartTogether`, `RollingMigration`, `Sealing`,
  `Unsealed`, `Rotation`, `SealedEvents`, `Revocations`, `Logins`), some running each pod as a process of its
  own, and `TxOutside`: what a transaction read is held against writers outside it.
- `just kv-e2e-test`.

### fixed
- Tests of the suites that could not fail now can (Cleanup counting what it removed, a reseal that lengthens a
  record's life, a forged record that a host's walk would seal).

# Release go/kv/postgres v0.14.0

### breaking
- The connection is TLS with the server's certificate verified for the host of the DSN, under the system's
  roots. Before, the DSN's `sslmode` decided, and without one pgx's default `prefer` fell back to plaintext
  without saying so. Now the driver's fallbacks are not used, nor `PGSSLMODE` from the environment.
- A DSN that names `sslmode` or another parameter of TLS (`ssl…`, `gssencmode`, `channel_binding`) is refused. A
  host with `?sslmode=disable` in its URL removes it and, for a database without TLS, passes
  `WithPlaintextAccepted()`.

### added
- `WithTLS(config)`: a CA of the deployment's own, another name to verify, a client certificate. A configuration
  that skips verification is refused.
- `WithPlaintextAccepted()`: the operator's acceptance of a connection without TLS, logged at `Open`.
- `OpenDB` and `OpenBus` take both options.
- `just kv-postgres-test`.

### fixed
- A DSN takes no parameter at all. Before, `?synchronous_commit=off` turned off the flush of every durable write,
  and `?host=` sent the connection to another host.
- A transaction holds a record it found absent against writers outside it, as `kv.Tx.Get` promises: it puts an
  expired placeholder in the record's place and locks it. Before, a `Set` outside could write the record under
  the transaction.

# Release go/kv/mariadb v0.5.0

### breaking
- A DSN with any parameter is refused; `?tls=false` is gone. For a database without TLS a host passes
  `WithPlaintextAccepted()`.

### added
- `WithPlaintextAccepted()`. `WithTLS` refuses a configuration that skips verification.

### fixed
- A migrator whose step reached the database after another migrator had applied the steps that follow it runs
  those steps again: an expand step that arrived after the contract step undoing it put back what was removed,
  while `kv_schema` said it was gone.

# Hosts of this repository

### breaking
- zero-pep-proxy: `PEP_DATABASE_URL` names no `sslmode`. `PEP_DATABASE_TLS_CA_PATH` names a CA bundle for the
  database's certificate; `PEP_DATABASE_PLAINTEXT_ACCEPTED=true` accepts a database without TLS.
- zero-pep-proxy no longer applies the session store's schema at start (servers.md rule 22, TASK-442): run
  `zero-pep-proxy migrate` before the rollout, with a `PEP_DATABASE_URL` whose user may change the schema, or set
  `PEP_DATABASE_MIGRATE=true` to let the server do it as before. Without either it does not start on a database
  whose schema lacks a step, and says so. Its own user then needs `SELECT, INSERT, UPDATE, DELETE` on `kv`,
  `kv_cache`, `kv_feed`, `kv_topic` and `SELECT` on `kv_schema`.
- zaddy keeps no database (maintainer, 2026-11-26): `revocations_database_url` is gone, and with it the session
  revocations of TASK-313. An `enforce_policy` with a `SessionCookie` enforcer is refused at start, as it would
  admit a signed-out session until its snapshot expires; a route that admits zero-pep-proxy's sessions uses
  `forward_auth` to its `/oauth2/auth`. A Caddyfile that names `revocations_database_url` does not start.
  Revocations without a database are TASK-443. zaddy no longer requires go/kv.
- zero-pdp (frozen): `DATABASE_PLAINTEXT_ACCEPTED=true` accepts a database without TLS; it has no setting for a
  CA of the deployment's own. It keeps applying its schema at start, recorded as the exception of a frozen
  host (TASK-442).

# Release 2026-11-26: go/kv v0.12.0, go/kv/postgres v0.13.0, go/kv/mariadb v0.4.0

Sealed events, and a guide for hosts (TASK-433 and TASK-434, the last steps of the kv plan in backlog doc-7).
Verified on the release branch: `just check` across all Go modules passed; kv on Postgres (Postgres 18,
`TEST_DATABASE_URL`, with `-race`) and `just kv-mariadb-test` (MariaDB 10.11 and 12.3, and a Galera cluster of
three writing nodes) passed on 2026-11-26.

# Release go/kv v0.12.0

### breaking
- `ErrSealedEvent` is gone: a transaction of a sealed store now publishes, sealed.

### added
- `NewSealedFeed(feed, keys, purpose)`: events are sealed and bound to the purpose, their topic and their number;
  one that was moved, altered or made up does not open and is left out, which shows as a missing number.
- A sealed store is a `Feed`, and its transactions publish sealed events. `WithSealedEvents(keys, purpose)`
  seals them under keys of their own, so that a program that only follows needs no key of the records.
- `NumberedFeed` and `NumberedTx` (`PublishNumbered`): the event is made by a function of its number. The memory
  store implements both.
- `kv/kvtest`: `SealedFeed` and `Resealer`.
- A guide for hosts: `go/kv/docs/hosts.md`.

# Release go/kv/postgres v0.13.0

### added
- `PublishNumbered` for the store and its transactions.

# Release go/kv/mariadb v0.4.0

### added
- `PublishNumbered` for the store and its transactions.

# Release 2026-11-26: go/kv v0.11.0, go/kv/postgres v0.12.0, go/kv/mariadb v0.3.0

Two classes of records: durable, for what must not be lost, and ephemeral, for what a loss only costs a fetch
(TASK-431, the sixth step of the kv plan in backlog doc-7; servers.md rules 11 and 12). Verified on the release
branch: `just check` across all Go modules passed; kv on Postgres (Postgres 18, `TEST_DATABASE_URL`, with
`-race`) and `just kv-mariadb-test` (MariaDB 10.11 and 12.3, and a Galera cluster of three writing nodes) passed
on 2026-11-26.

# Release go/kv v0.11.0

### added
- `Durability` (`Durable`, `Ephemeral`), `Classed` and `DurabilityOf(store)`: a consumer of what must not be lost
  checks the class of the store it is given, at start. A store that does not say its class is durable.
- `WithMemoryEphemeral()`: the memory store as an ephemeral one.
- `ErrEphemeralEvent`: an ephemeral store publishes no events, in a transaction or outside one.
- `kv/kvtest`: `Ephemeral`.

### changed
- A sealed store is of the class of the store below. Over an ephemeral store it seals for that class: a record
  sealed for one class does not open in the other. Durable records are sealed and opened as before.

# Release go/kv/postgres v0.12.0

### added
- `WithEphemeral()`: a store of ephemeral records in the table `kv_cache`, which is `UNLOGGED`; its
  transactions do not wait for their commit to be flushed. Schema step 4: run `Migrate` before the rollout, or
  keep `WithMigrate()`. The server's role needs on `kv_cache` what it needs on `kv`.

# Release go/kv/mariadb v0.3.0

### added
- `WithEphemeral()`: a store of ephemeral records in the table `kv_cache`. Schema step 4, with the same rights
  for the server's user. MariaDB writes it no faster than `kv` (measured); the class is the same as in the
  other backends.

# Release 2026-11-26: go/kv v0.10.0, go/kv/postgres v0.11.0, go/kv/mariadb v0.2.0

Transactions over records that belong together, and an ordered feed of events per topic that replicas follow
(TASK-432, the fifth step of the kv plan in backlog doc-7). Verified on the release branch: `just check` across
all Go modules passed; kv on Postgres (Postgres 18, `TEST_DATABASE_URL`, with `-race`) and `just kv-mariadb-test`
(MariaDB 10.11 and 12.3, and a Galera cluster of three writing nodes) passed on 2026-11-26.

# Release go/kv v0.10.0

### added
- `Transactor` and `Tx`: a function runs in one transaction; what it reads with `Get` stays as read, and what it
  writes and publishes takes effect together or not at all. The function may run more than once; records are
  named, not searched; at most `MaxTxOps` (256) calls. Records that change together hang under a root record
  that every transaction reads first and writes last: across the writing nodes of a cluster a record that was
  only read is not protected.
- `Feed`: `Publish(topic, event, retention)`, `Follow(topic, from)`, `Latest(topic)`. Events of a topic are
  numbered from 1 without a gap in the order of their commits, delivered at least once and in order, and gone
  after their retention.
- The memory store is both. A sealed store is a `Transactor` that seals and opens record by record; its
  transactions refuse to publish (`ErrSealedEvent`), since the event would not be sealed.
- `kv/kvtest`: `Feed` and `Tx`.

# Release go/kv/postgres v0.11.0

### added
- `Tx` and the feed. Schema step 3 (`kv_topic`, `kv_feed`): run `Migrate` before the rollout, or keep
  `WithMigrate()`; a replica of v0.10.0 keeps working on a database that has it. The server's role needs
  `SELECT, INSERT, UPDATE, DELETE` on `kv_feed` and `kv_topic` as on `kv`.
- A follower listens for notifications on a connection of its own and looks every 30 seconds without one
  (`WithFeedPoll`): a notification that is lost costs time, not an event.

### changed
- `Cleanup` also removes the events whose retention is over.

# Release go/kv/mariadb v0.2.0

### added
- `Tx` and the feed. Schema steps 2 and 3 (`kv_topic`, `kv_feed`), with the same rights for the server's user.
  A follower looks every second (`WithFeedPoll`).

### changed
- A statement or transaction that lost against another writer is tried up to 32 times, with pauses up to 64 ms
  (before: 8 times): the publishers of one topic through several writing nodes of a cluster each lose many
  times before all have committed.
- `Cleanup` also removes the events whose retention is over.

# Release 2026-11-25: go/kv/postgres v0.10.0, go/kv v0.9.1

The Postgres backend takes user and password beside its DSN, reads by prefix over an index, cleans in batches
and uses pgx's pool (TASK-430, the fourth step of the kv plan in backlog doc-7). Verified on the release branch:
`just check` across all Go modules passed; kv on Postgres (Postgres 18, `TEST_DATABASE_URL`, with `-race`), the
revocations of zero-pep-proxy over Postgres (`PEP_PG_DSN`) and `just kv-mariadb-test` passed on 2026-11-25.

# Release go/kv/postgres v0.10.0

### breaking
- `Open(ctx, dsn, user, password, opts...)` and `OpenBus(ctx, dsn, user, password)`: the DSN is the address alone
  (`postgres://host:port/database?sslmode=…`), as in go/kv/mariadb. A DSN that carries a user or a password, in
  the URL or as a parameter (`user`, `password`, `passfile`, `service`, `servicefile`), is refused, and so is
  one that is not a URL. What the driver would take from the environment (`PGUSER`, `PGPASSWORD`) is not used.
  A host whose configuration still holds one URL with everything in it calls `SplitURL`.
- `Migrate` takes connections from `OpenDB(dsn, user, password)`.
- A new schema step, 2: run `Migrate` before the rollout, or keep `WithMigrate()`. A replica of v0.9.0 keeps
  working on a database that has the step (an expand step).

### added
- Schema step 2: an index of the keys in the collation "C". `Keys` and the walk of the marks (`MarkedOther`,
  `CountMarkedOther`, `Marks`) read a range of it; before, each read the whole table. The step builds the index
  in its transaction; for a table of many millions of records build it beforehand with `CREATE INDEX
  CONCURRENTLY idx_kv_key_c ON kv (key COLLATE "C")`, which the step then finds.
- `SplitURL`, `OpenDB`.

### changed
- Keys are listed in the order of their bytes, as in memory and in go/kv/mariadb, whatever the database's
  collation.
- `Cleanup` deletes expired records in batches of 1000, each a transaction, and one replica at a time: a
  replica that finds another at it returns with what it removed, which may be nothing.
- pgx's own pool (`pgxpool`) instead of database/sql; `SetMany` is one batch in one transaction.
- zero-pdp, zero-pep-proxy and zaddy keep their one connection URL (`PEP_DATABASE_URL`,
  `revocations_database_url`) and take it apart with `SplitURL`.

# Release go/kv v0.9.1

### added
- `kv/kvtest`: keys are in the order of their bytes; an empty value is a value.

# Release go/kv/mariadb v0.1.0

The MariaDB backend of kv, a module of its own (TASK-429, the third step of the kv plan in backlog doc-7).
Verified on the release branch: `just check` across all Go modules passed; `just kv-mariadb-test` passed on
2026-11-25: the contract of a backend and the schema steps against MariaDB 10.11 and 12.3, and the same contract
with every call through another writing node of a Galera cluster of three (12.3), with `-race`.

### added
- `Open`, `Migrate` with `To` and `Contract`, `WithMigrate`, `WithMark` as in go/kv/postgres: `kv.Store`,
  `kv.Swapper` and `kv.Marker` over MariaDB, the schema in numbered steps, `Open` without DDL.
- For a single node, a primary with replicas and Galera with one or several writing nodes: no lock of one node,
  a statement that lost against another writer is repeated a bounded number of times, and in a cluster a session
  waits for the cluster's commits (`WithSyncWait`: automatic, always, never).
- The DSN is the address alone, `mariadb://host:port/database`; user and password are parameters of `Open` and
  `OpenDB` beside it, and a DSN that carries either is refused. TLS unless the DSN says `tls=false`; `WithTLS`
  for a server the system's roots do not vouch for.
- A key is at most 1024 bytes (`MaxKeyLen`); a longer one is refused (`ErrKeyTooLong`), never cut short.
- New requirement: `github.com/go-sql-driver/mysql` v1.10.2 (pure Go, no cgo, no `unsafe`), which requires
  `filippo.io/edwards25519` v1.2.0. No other module of this repository requires either.

# Release 2026-11-25: go/kv v0.9.0, go/kv/postgres v0.9.0

The Postgres schema changes in numbered steps that a migrator applies, and a server no longer changes its schema
(TASK-428, the second step of the kv plan in backlog doc-7; servers.md rule 22). Verified on the release branch:
`just check` across all Go modules passed; kv on Postgres (Postgres 18, `TEST_DATABASE_URL`, with `-race`) and
the revocations of zero-pep-proxy over Postgres (`PEP_PG_DSN`) passed on 2026-11-25.

# Release go/kv v0.9.0

### added
- `kv/schema`: numbered schema steps, which of them are pending, and whether a program may work on the schema it
  finds; no SQL and no driver.
- `kv/kvtest`: the contract of a backend as tests (`Store` with `Swapper`, `Marker`). It is test code.

# Release go/kv/postgres v0.9.0

### breaking
- `Open` applies no schema. It reads the steps the database records (`kv_schema`) and fails with an error that
  is a `schema.ErrVersion` when a step it needs is missing, or when a contract step it does not know was
  applied. A host does one of two things before it takes this release: run `postgres.Migrate` over a connection
  with schema rights before the rollout, or pass `postgres.WithMigrate()` to `Open`, which applies the missing
  expand steps as before. A database of an earlier release is adopted by either: its schema is step 1, and its
  data is not touched.
- The server's role needs `SELECT, INSERT, UPDATE, DELETE` on `kv` and `SELECT` on `kv_schema`; with
  `WithMigrate()` also the right to create and alter tables.

### added
- `Migrate(ctx, db, opts...)` with `To(version)` and `Contract()`: each step is one transaction under an advisory
  lock and is applied once, however many migrators run; a contract step only when asked.
- `WithMigrate()`.

### changed
- zero-pdp, zero-pep-proxy and zaddy pass `WithMigrate()` and behave as before.

# Release 2026-11-25: go/kv v0.8.0, go/kv/postgres v0.8.0

The Postgres backend is a module of its own, so that a module requiring kv has no database driver in its module
graph (TASK-427, the first step of the kv plan in backlog doc-7). Verified on the release branch: `just check`
across all Go modules passed; kv on Postgres (Postgres 18, `TEST_DATABASE_URL`, with `-race`) passed on
2026-11-25, in the workspace and as a build outside it.

# Release go/kv v0.8.0

### breaking
- The package `kv/postgres` is no longer part of this module; it is the module
  `github.com/gematik/zero-lab/go/kv/postgres`, at the same import path. A consumer that imports it changes no
  code and takes both in one step: `go get github.com/gematik/zero-lab/go/kv/postgres@v0.8.0`, which lifts kv
  with it. A `go.mod` that names a kv below v0.8.0 beside the new module does not build: Go finds the package
  twice and says so (`ambiguous import`).

### changed
- go/kv requires nothing outside the standard library: pgx and its requirements leave the module graph of every
  consumer that does not use Postgres.

# Release go/kv/postgres v0.8.0

### added
- The PostgreSQL backend of kv as a module, unchanged in behaviour from the package of go/kv v0.7.0 (schema under
  an advisory lock, TASK-423). It requires go/kv v0.8.0.

# Release 2026-11-25: go/oidf v0.55.0, go/oidftest v0.1.0

The test federation is a module of its own, so that oidf requires nothing a test needs (TASK-406). Verified on
the release branch: `just check` across all Go modules passed; OpenID Federation (`just oidf-test`) against
https://app-ref.federationmaster.de passed on 2026-11-25.

# Release go/oidf v0.55.0

### breaking
- The package `oidf/oidftest` is gone; it is the module `github.com/gematik/zero-lab/go/oidftest` (TASK-406).
  A test that imported it changes the import path and requires the new module.

### changed
- A metadata policy is ignored on purpose; the parser says why (TASK-292).

# Release go/oidftest v0.1.0

### added
- oidf's test federation (a federation master and a sektoral IDP on one test server) as a module of its own,
  with oidf's login tests. It requires go/oidf v0.55.0. It is for tests: `just mod-check` refuses an importer
  that is not one.

# Release go/kv v0.7.0

Replicas that start together against an empty database all start, and the revocation sets zero-pep-proxy and zaddy
share. Verified on the release branch: `just check` across all Go modules passed; kv on Postgres (Postgres 18,
`TEST_DATABASE_URL`, with `-race`) passed on 2026-11-25.

### added
- `kv/revoked`: revocation sets shared between replicas over the store and the bus (TASK-313).

### fixed
- `postgres.Open` applies the schema in one transaction under an advisory lock. Before, two processes that opened
  the same database at the same moment raced on the schema: one failed with `duplicate key value violates unique
  constraint "pg_type_typname_nsp_index"` on an empty database, or with `deadlock detected` (TASK-423).

# Release go/zaddy v2.11.9-zero.1

zaddy is now versioned as the Caddy it builds with plus our revision (TASK-422): this is Caddy 2.11.9 with our
first revision on it, the image is `zero-caddy:2.11.9-zero.1`, and `zero-caddy` prints `2.11.9-zero.1`. Verified on
the release branch: `just check` across all Go modules passed; `govulncheck` reports no vulnerabilities.

### breaking
- The module path is `github.com/gematik/zero-lab/go/zaddy/v2` (TASK-422).
- The image tag is the version alone; `-caddy<version>` is no longer appended.
- A policy with a SessionCookie enforcer is refused at provisioning without `revocations_database_url` (TASK-313).
- `enforce_policy` refuses a non-canonical path and checks the DPoP `htu` against the path as received (TASK-359,
  TASK-360).

### added
- `revocations_database_url`: zaddy follows the revocations zero-pep-proxy shares over the kv store and bus, before it
  serves, and does not start when it cannot read them (TASK-313).
- The `protected_resource_metadata` handler serves RFC 9728 metadata from the `pep` block, with `scopes_supported` and
  `metadata_member`; every 401 names it in `resource_metadata` (TASK-379).
- Without `jwks_path` the authorization server's keys come from its RFC 8414 metadata through the egress client, read at
  start and refreshed every 15 minutes in the background, never on the request path (TASK-379).
- The egress client takes the forward proxy, with credentials from `egress_proxy_credentials_path` (TASK-407).

### changed
- Every access token names the resource and says it is one by its `typ` (TASK-366).
- OpenTelemetry 1.47.0, fixing GO-2026-6974 and GO-2026-6975 (baggage parsing reachable from every request; TASK-418).
- Every dependency at its latest version that builds with Caddy 2.11.9 (TASK-421). quic-go v0.63.0 and
  go.step.sm/crypto v0.91.0 stay: Caddy 2.11.9 does not build with their latest releases. The module needs Go 1.27.3
  (slackhq/nebula v1.12.0).
- pep, kv and egress are pinned at main a574be18 (pseudo-versions); their changes since go/pep v0.29.0 and
  go/kv v0.6.0 are not tagged yet, and egress has no tag.

# Release 2026-11-22: go/kv v0.6.0, go/dpop v1.0.0-beta.4, go/pep v0.29.0, go/pep/proxy v0.6.0

The request checks of servers.md rule 28 and the RFC 9700 findings of TASK-259 for the PEP, and key files read
once at start (servers.md rule 8). Verified for all four on main at da17652c:
- `just check` across all Go modules passed; `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- OpenID Federation (`just oidf-test`) against https://app-ref.federationmaster.de; kv on Postgres (Postgres 18,
  `TEST_DATABASE_URL`) and the revocations of zero-pep-proxy over Postgres (`PEP_PG_DSN`): all passed on
  2026-11-22.
- Live logins on zerobin with `spilikin/zero-pep-proxy:0.5.1-dev.aa2d9929` (main at aa2d9929, the code of this
  release): Techniker Krankenkasse RU2 (OpenID Federation, decoupled) and the gematik IDP-Dienst through the
  gematik Authenticator and the TI-Gateway, 2026-11-22.

# Release go/kv v0.6.0

### breaking
- `LoadKeyring` and `LoadKeychain` read their file once, at start, and no longer follow it; a changed file takes
  effect with a rollout (servers.md rule 8). `Current`, `Lookup`, `Entries`, `Revoked`, `Ready` and `NameKeys`
  do no file I/O (TASK-396).
- `WithKeychainCheck` is removed: it looked only at a changed file. A consumer holds the file it starts with
  against what is sealed through `Entries` and `Revoked`.

# Release go/dpop v1.0.0-beta.4

### added
- `IsToken68`: the token68 syntax of DPoP and Bearer credentials (RFC 9110 Section 11.2), for go/pep (TASK-353).

# Release go/pep v0.29.0

### breaking
- The Bearer enforcer refuses a sender-constrained token (any `cnf` member) with 401 `invalid_token`; an
  `any_of` of bearer and DPoP still admits it with its proof (TASK-365).

### security
- Bearer credentials are read as DPoP ones are: one `Authorization` header, the scheme in any case, token68
  within 16 KiB, else 400 before a token is parsed. An access token and a session snapshot are held to their
  size and compact form before they are parsed (servers.md rule 28, TASK-353).

# Release go/pep/proxy v0.6.0

### breaking
- A request whose `Host` is neither the host of `PEP_PUBLIC_URL` nor a name in the new `PEP_HOSTS` is answered
  421 before anything looks at it. A deployment whose front proxy sends another Host sets `PEP_HOSTS`
  (TASK-354).
- `/oauth2/start`, `/oauth2/sign_in` and the callback declare their parameters: 400 for one that occurs twice,
  an unknown one, an `rd` outside its grammar (a backslash or a control character included), an issuer the
  chooser does not list and a scope the backend was not configured with. The callback refuses a repeated
  parameter and ignores an unknown one. The shipped Caddyfile encodes the return-to (TASK-351).
- The gateway answers 400 to a path that is not canonical before any route matches; a prefix matches on a
  segment boundary only, and a non-canonical route prefix is refused at load (TASK-350).
- Key files are read at start (go/kv v0.6.0): rotating the session store key is a rollout.

### security
- A redirect login completes only in the browser that started it (RFC 9700 Section 2.1.1): a callback without
  the cookie of the session its `state` names is refused before the code is redeemed, and the session and its
  state are removed. Decoupled (OpenID Federation) and authenticator (idpd) logins are cross-device and
  complete without the cookie; `docs/DESIGN.md` §3 names the risk that remains and the mitigations in force
  (TASK-364).
- The first callback that names a state consumes it, whatever its outcome (RFC 9700 Section 4.2.4); every
  answer of the callback carries `Cache-Control: no-store` and `Referrer-Policy: no-referrer` (TASK-369).
- The gateway removes the session cookie and the snapshot from what it forwards upstream and leaves the
  application's cookies as they came (RFC 9700 Sections 4.9 and 4.13, TASK-370).
- The request header is bounded at 64 KiB, and a session cookie that is not the 43 base64url characters the
  server sets names no session without the store being asked (TASK-354).

# Release go/kv v0.5.0

The keychain gets the format it is meant to keep, before anything but a test installation uses it (TASK-388),
and `Reseal` reaches the records of before the marks (TASK-387).

### breaking
- The keychain file has one format and the one of v0.4.0, taken from the notification service of ZETA Guard, is
  no longer read. A file states its `purpose`, its `entries` (`id`, `version`, `activeFrom`, `kekId`, the names
  of its `keys`, `wrapped`) and what is `revoked`. Everything an entry says is bound into its wrapping as
  associated data; before, only the id was, so an entry could be given another time.
- What is wrapped is a JSON object of named keys. Every entry has `seal`; `name` is optional, and the name key in
  force is that of the newest entry at or below the sealing one that has one.
- `ParseKeychain` and `LoadKeychain` take the purpose and refuse a file for another.
- `LocalKEK.Extend` makes a file or its next entry and replaces `NewEntry`.

### added
- `WithKeychainCheck`: a consumer looks at a changed file before its keys are taken, and refuses one that lacks
  an entry still needed. `Entries` and `Revoked` say what a file holds.
- `Marker.Marks`, `Resealer.SealedByKeys` and `Resealer.Mark`, for that check.

### fixed
- `Resealer.Reseal` also writes a record again when the current key sealed it but the store below marks it
  otherwise or not at all. Such a record was counted among the others in every walk and never marked, so a
  store that came from a version without marks never ran out of others (TASK-387).

### verified
- `just check` across all Go modules passed on 9e4530a8 (main), 2026-11-19; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`.
- kv on Postgres (Postgres 18, `TEST_DATABASE_URL`) passed on the branches of pull requests 93 and 95, whose kv
  code is what main holds (3bd24153); it was not run again for the tag.

# Release go/kv v0.4.0

What a server needs to change the keys that seal its records without losing the records that outlive a key
(TASK-381). Nothing existing changes its signature, except that `postgres.Open` gains variadic options.

### added
- `Keychain`: a key ring of versioned entries (`<family>-v<N>`, `activeFrom`), each holding a key that seals and
  a key for names, wrapped together under a key-encryption key that an `Unwrapper` holds (servers.md rule 19).
  The file format is the keychain of the notification service of ZETA Guard. `LocalKEK` is the unwrapper for
  development. A keychain follows its file like `Keyring` and asks the key service only for new entries.
- `WithKeychainAgreement` and `Keychain.Ready`: an entry whose time has come is in force only when the caller
  says the replicas agree on it (servers.md rule 22).
- `Marker`: a store keeps a mark beside each record and finds the records with another mark or none.
  `NewMemory` has `WithMemoryMark`; a wrapping store over one without marks returns `ErrNotMarker`.
- `Resealer` on the store of `NewSealed`: `SealedBy`, `Reseal`, `Rename`, and over a marked store `Others` and
  `CountOthers`. `SealedMarker` and `WithSealedClass` make the mark of a sealed record the format of the seal,
  the ID of its key and a class the caller chooses.
- `NameKey`.

### changed
- `kv/postgres` keeps marks in two nullable columns, `mark` and `marked_at`, added without rewriting the table.
  A row written by a version before the marks counts as not marked.

### verified
- `just check` across all Go modules passed on f89259c5 (main), 2026-11-18; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`.
- kv on Postgres (Postgres 18, `TEST_DATABASE_URL`) passed on the branch of pull request 91, whose kv code is
  what main holds (6caf44a6); it was not run again for the tag.

# Release go/oidf v0.54.2

### fixed
- `FetchSignedJwks` takes a signed key set that states no `exp`, which OpenID Federation 5.2.1 leaves optional;
  0.54.1 refused it, so no login could begin at a provider that publishes one, such as the reference IDP
  https://gsi-ref.dev.gematik.solutions (TASK-376). Such a key set is never kept in the document store: every call
  fetches it and verifies it with the keys of the provider's entity statement, so a replaced set is not served
  again. A key set that states `exp` is held to it as before, and the master's IdP list still has to state its
  `exp`.

### verified
- `just check` across all Go modules passed on 35375b02; `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
  The recipe loops had to be made to parse under macOS bash 3.2 first (TASK-377).
- The OpenID Federation suite (`just oidf-test`) and `TestNewAtALiveFederationMaster` passed against
  https://app-ref.federationmaster.de on 35375b02, 2026-11-18.
- The entity statement and signed key set of every provider on the IdP lists of
  https://app-ref.federationmaster.de (108) and https://app.federationmaster.de (119) were fetched and verified
  on 35375b02, 2026-11-18: all 227 passed. Two of them, both in the reference federation, state no `exp`:
  https://gsi-ref.dev.gematik.solutions and https://sidp-c01-ru.d-trust.net/realms/sidpdtr01.

# Release 2026-11-18: oidf and kv pinned to current modules

No code changes: each module's go.mod pins the current versions, so a build outside the workspace resolves the
same code the workspace tests.

## go/oidf v0.54.1

### changed
- Requires openid v0.55.1.

## go/kv v0.3.1

### changed
- Requires jackc/puddle v2.2.4 (indirect).

# Release 2026-11-17: errors without peer input (rule 14), mounted trust bundles, shared DPoP replays in zaddy, pkcs12 P12-041 parity

Errors refusing a peer's input name the field, a fixed reason, an HTTP status or a registered error code; they
no longer quote what the peer sent, nor the JSON decoder's message, which quotes member names and values
(TASK-337, servers.md rule 14). The decoder's error still unwraps, so `errors.Is` and `errors.As` work as before.
Apart from tipki's new package, idpd's BundleTrust and zaddy's new option, no exported API changes.

## go/brainpool v1.4.1

### fixed
- A refused JWK or token no longer names the key type, curve or alg it carried (TASK-337).

## go/tipki v0.33.0

### added
- `bundlefile` (TASK-289): the current TrustStore of a mounted trust bundle, plain or gzipped (one member, 16 MiB
  read and decompressed), read again when its content changes, so a ConfigMap's symlink swap is seen. A replacement
  that does not verify, is older or carries an older list never replaces the store in use, which stands until
  `fetched_at` plus 24 h or the list's NextUpdate. `New` fails when no valid bundle loads; `Current` never hands out
  an empty store.

### fixed
- A refused bundle or `roots.json` is not quoted, and a bundle too old is refused without its label (TASK-337).

## go/openid v0.55.1

### fixed
- ID token claims that do not decode are named, not quoted; a key set's server is named by its status code, not
  its reason phrase; an unknown issuer is not repeated (TASK-337).

## go/pep v0.28.1

### fixed
- A refused token's kid, alg and claims stay out of errors; each refusal names the claim or a fixed reason
  (TASK-337).

## go/pep/proxy v0.5.1

### fixed
- A refusal by the PAR, authorization or token endpoint names the endpoint, the status and a registered OAuth
  error code; the body, an unregistered code and `error_description` stay out of errors and the callback's log.
  Gateway claims and an undecodable OAuth error are named, not quoted (TASK-337).

## go/idpd v0.3.0

### breaking
- `NewBundleTrust` takes a `*slog.Logger`; `ClientConfig.Logger` is new; `BundleTrust` has `Close` (TASK-289).

### changed
- `BundleTrust` reads its bundle through `tipki/bundlefile`: gzipped bundles are accepted, the file is read again
  every minute, and a bad or missing replacement keeps the bundle in use until its age limit instead of refusing at
  once (IDPV-005, TASK-289).
- idpd logs nothing on the default logger (TASK-338): the PEM errors of `SignWithSoftkeyPEM` reach the caller
  through the signer, and the debug lines, one of them the whole discovery document, are gone.

### fixed
- An IDP-Dienst's error, in a body or a redirect, is named by its status and a numeric `gematik_code`;
  `error` and `gematik_error_text` stay in the fields (TASK-337).

## go/zaddy v0.9.0

### added
- `dpop_replays storage` in the global `pep` block (TASK-310): accepted DPoP proofs are kept in Caddy's configured
  storage, shared by every replica on the same storage, so a proof replayed at another replica is refused (RFC 9449
  §11.1). Each record is checked and written under its storage lock; any storage error refuses the proof (rule 16);
  expired records are swept every minute. Without the option replays stay in memory per replica, with a warning.

## go/epa v0.28.0

### changed
- `vau`: the IV's counter is written big-endian, as gematik lib-vau writes it (A_24628-01, TASK-346). Receivers
  read the IV from the record, so both orders interoperate.
- cloudflare/circl leaves go/epa: the Kyber tests decapsulate committed vectors made once with circl v1.6.5
  (TASK-349).
- The proxy's answers name an Aktensystem's errorCode again when I_Authorization_Service,
  I_Entitlement_Management or I_Information_Service register it, so a client tells a missing record from a
  missing entitlement or a locked account; another code is named generically, `errorDetail` never (TASK-337).

### fixed
- An Aktensystem's answers, VAU error messages, decoder messages and the KVNR stay out of errors and logs; a
  VAU error message is named by its code (TASK-337).

## go/pkcs12 v1.0.0-rc.5

### changed
- The P12-041 check of PrivateKeyInfo follows the rules now stated in spec/pkcs12 (TASK-334): OIDs of 1 to 39
  octets with minimal arcs of at most 2^32-1, parameters one DER element, a fixed set of universal types, depth
  64. A keyBag's segmented publicKey [1] is joined before the check (TASK-335).
- Refused now, as ti-pkcs12 refuses them (TASK-335): BIT STRING segments with more than 7 unused bits or unused
  bits without content, and non-minimal high tag numbers. Depth is counted per layer from the outermost element
  (P12-004).
- Go and Rust agree on the 62 check and 22 keyBag vectors in `spec/pkcs12/testdata/private-key-info.json`, which
  seed `FuzzCheckPrivateKeyInfo`, and on 300,000 mutated inputs.

## verified
- `just check` across all Go modules passed on 2f5a36fe and again on 34d7228e, the branch with TASK-289 and TASK-310 as merged (main 6c6c7a43 has the same Go code); there idpd's `mod-check` waited on the tipki tag with `bundlefile`, which `just sync` pins in this release. `go get -u` changed nothing in the modules released; `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- OpenID Federation (`TestFederation`, `TestNewAtALiveFederationMaster`) against app-ref, kv on Postgres 17.
- idpd: trust download (IDPV-007), IDP certificates with the exported reference bundle (IDPV-005), SMC-B login, on 2f5a36fe and again on ae88a976 with `bundlefile`.
- ePA connect at provider 1 and provider 2 with `EPA_VAU_CERT_VERIFY=enforce`. ePA entitlement passed, run by the maintainer on 2026-11-17.

# Release go/epa v0.27.0

### breaking
- `vau`: `Decrypt` and `DecryptResponse` take the request's counter, and a response carrying another request's
  counter is refused before decryption (`ErrResponseCounter`, A_24633, TASK-345). The minimum record length is
  72 bytes. `EncryptNestedResponseData` and `DecryptNestedRequestData` change with it.
- `vau`: CBOR is decoded strictly (TASK-344): a duplicate key, a key in another case, an unknown key in a message
  of fixed form, a tag, null (except `ocsp_response`, read as absent), trailing bytes and bodies beyond their bound
  (64 KiB per message, 128 MiB per response) are refused with sentinel errors that name at most a field.
  Unknown attributes of the server's keys and of error messages are ignored whatever they hold
  (A_24425-01, A_24635).

### security
- Kyber768 v3.02 is built on the standard library's `crypto/mlkem` and `crypto/sha3`; cloudflare/circl is
  only a test comparison (TASK-343, decision-18).
- Server key verification (TASK-342, A_24624) stays optional: off, warn or no verifier go on with one warning
  naming what was not checked or did not hold. With `enforce`, the handshake is refused before M3 for an
  empty or wrong `cert_hash`, expired keys, a missing, not good, older than 24 h or foreign-issued stapled OCSP
  response, a certificate the CertData CA did not sign, a profile other than `epa-vau-aut`, an environment
  other than the channel's, or a chain or signature the verifier refuses. The CertData fetch runs under the
  handshake's context with a bounded body. `OpenChannelContext` is new; `OpenChannelVerified` is unchanged.

### fixed
- Errors no longer quote a peer's key ID; a peer's error text is quoted and cut to 200 characters.

### verified
- `just check` across all Go modules passed on 951341fc; the merge onto main changed no Go code; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`.
- ePA connect (`TestEPA_Connect/provider2`) against the reference environment passed on 951341fc in warn and in
  enforce mode, "VAU signed keys verified"; ePA entitlement (`TestEPA_Entitle/provider2`) in enforce mode passed,
  run by the maintainer on 2026-11-16. Provider 1 was not tried.

# Release go/oidf v0.54.0

### breaking
- One configuration type for YAML and JSON: `FileConfig` and what it holds carry json tags with the names of the
  yaml ones, so a program reads a relying party from either format (TASK-341).
- The names change in both formats: `sub` is `entity`, `fed_master_url` is `master`,
  `fed_master_entity_statement_uri` is `master_entity_statement_uri`. A file with the old names is refused at
  start as one with an unknown field.
- `fed_master_jwk` is gone: `master_jwk_path` names a file with the master's JWK as JSON, which the host reads
  like the relying party's keys and hands over as `Keys.Master`. `Jwk.UnmarshalYAML` is removed.

### verified
- `just check` across all Go modules passed on 0faf2a6f; the merge onto main changed no Go code. `api-lint` was
  skipped without `GEMATIK_API_TOOLS_DIR`.
- The OpenID Federation suite and `TestNewAtALiveFederationMaster` passed against
  https://app-ref.federationmaster.de on 4e8d7ee9, 2026-11-16.

# Release go/pep/proxy v0.5.0

### breaking
- zero-pep-proxy reads the relying party with oidf v0.54.0's names (`entity`, `master`,
  `master_entity_statement_uri`, `master_jwk_path`); configurations with the old names are refused at start and
  must change with this image (TASK-341). zero-lab-k8s `values-pep.yaml` changes with it.

### verified
- As go/oidf v0.54.0; kv on Postgres (Postgres 17) passed on 4e8d7ee9.

# Release go/metsubushi v0.3.1

### fixed
- `GET /` answers curl and programs with the request echoed back, as `/api/anything` does: method, URL,
  query arguments, every header and the client address, so a smoke test behind the PEP sees the headers it
  added. 0.3.0 answered with the pod info of `/api/info` (TASK-340).

### verified
- `just lint golangci modernize test` for metsubushi; a test checks the echoed header and query argument.

# Release 2026-11-15: encoding/json/v2 across the Go modules

Every module below reads and writes JSON with encoding/json/v2 and requires go 1.27.0 (TASK-323). Where
JSON comes from outside, a member named twice, a member name in another case and invalid UTF-8 are refused,
where v1 kept the last duplicate, folded case and replaced bad bytes (servers.md rule 28). Formats that are
ours refuse unknown members; someone else's (OAuth, OIDC, JOSE, gematik's) still ignore them. Signed, hashed
and compared output is written with sorted members and stays byte-identical to v1's; `<`, `>` and `&` are no
longer escaped in other output, which is the same JSON. go/pdp stays on v1 and is not released: zeta-pdp-go
replaces it.

Verified for all of them, on main at 38962403 (code identical to 8c7d770b):
- `just check` across all Go modules passed on 8c7d770b; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`. Dependencies were bumped and tidied on 62a5f58a; nothing newer since.
- OpenID Federation (`just oidf-test` and `TestNewAtALiveFederationMaster`) against
  https://app-ref.federationmaster.de; kv on Postgres (Postgres 17); idpd SMC-B, idpd IDP certificates
  (against a reference bundle from `ti pki trust export --env ref`) and idpd trust download; ePA connect
  against provider 2 of the reference environment (VAU, authorization, record status, consent): all passed
  on 2026-11-15. Provider 1 was not tried. ePA entitlement was waived by the maintainer: it needs the VSDM
  key, and connect already shows the Aktensystem's answers decoded under exact member names.

# Release go/openid v0.55.0

### breaking
- `Login.Claims` is a `jsontext.Value` (was `json.RawMessage`).
- `providers` no longer logs the providers it builds; the host logs them (TASK-332).

### changes
- encoding/json/v2: `TokenResponse.Claims` refuses a member twice, invalid UTF-8 and names in another case.

# Release go/oidf v0.53.0

### breaking
- The `Extra` maps of `Metadata`, `OpenIDRelyingPartyMetadata` and `FederationEntityMetadata` hold
  `jsontext.Value` (was `json.RawMessage`).

### changes
- encoding/json/v2; the signed entity statement and signed JWKS are written with one set of options, sorted
  and escaped as before, and a test pins their bytes.

# Release go/dpop v1.0.0-beta.3

### security
- A proof whose header or payload names a member twice, or is not UTF-8, is refused
  (`invalid_dpop_proof`); before, a claim named twice in the payload was accepted with the last value. Member
  names match exactly.

### fixed
- `WriteTokenError` answers when a description is not UTF-8, where it would have panicked under v2.

# Release go/nonce v0.24.0

### changes
- go 1.27.0.

# Release go/kv v0.3.0

### changes
- go 1.27.0.

# Release go/brainpool v1.4.0

### changes
- encoding/json/v2: JWKs and tokens refuse a member twice, invalid UTF-8 and names in another case; JOSE
  headers and claims are written with sorted members, as before. go 1.27.0.

# Release go/pkcs12 v1.0.0-rc.4

### changes
- go 1.27.0; the conformance corpus is read with encoding/json/v2.

# Release go/tipki v0.32.0

The first tag since v0.31.1, carrying the TLS checks, the trust download and the OCSP responder rules
(TASK-288).

### breaking
- OCSP asks only about the end entity, and a responder is trusted as TUC_PKI_006 says: one only the
  verified TSL names is accepted as `tsl_listed` with the warning `ocsp_responder_not_rfc6960`.
  `SkipSubCARevocation` and `ResponderAuthorization.CA` are gone (TASK-270).
- The warning `issued_before_ca_expiry` is `ca_expired` (TASK-270).

### added
- `titls`: the ti profile's TLS server check (spec/pki-validation), a web profile, a `tls.Config` per
  profile, a bounded verdict cache, and `NewWebHTTPClient` for hosts (TASK-98). The web profile accepts RSA
  2048 to 2999 bits with `key_phased_out` and a missing revocation status with `revocation_unavailable`,
  and does not reuse such a verdict (TASK-282).
- `fetch`: TSL download and refresh for every environment (TASK-98.4).
- `OCSPChecker` bounds its result cache and the responders it rests (TASK-234).

### changes
- A path that cannot be built is `chain_incomplete` whatever its links are signed with (TLSV-020, TASK-233).
- encoding/json/v2: the bundle reader still refuses unknown members and now names no member it refuses;
  roots.json, gematik's format, ignores unknown members.

# Release go/idpd v0.2.0

### breaking
- `NewClient` takes the host's HTTP client; there is no default (TASK-98.5).
- The IDP-Dienst kind no longer logs the providers it builds; the host logs them (TASK-332).

### changes
- The TLS to the IDP-Dienst is checked on the web profile, and trust material can be downloaded with
  `tipki/fetch` (TASK-98).
- encoding/json/v2: a response is exactly one JSON value; a member twice and invalid UTF-8 are refused.

# Release go/epa v0.26.0

### breaking
- An Aktensystem is reached only under a configured TLS verification; zero-epa uses the ti profile over its
  own TSL (TASK-98.5). Configuration such as `EPA_TI_BIN` is read in `cmd/` and handed in (TASK-89).

### added
- VAU-nonPU-Tracing outside production, and no plaintext in the request log (A_24477, A_27671, TASK-216).

### changes
- encoding/json/v2. The Aktensystem's answers are read within 1 MiB; the entitle body within 256 bytes,
  unknown members refused. An Aktensystem error page that is not UTF-8 keeps the proxy's answer JSON.

# Release go/pep v0.28.0

### breaking
- Enforcer policies (also zaddy's configuration) refuse unknown members, so a misspelled member stops the
  start instead of being ignored.
- Without `WithSlogger` nothing is logged; the enforcers log through the context's logger (TASK-332).

### security
- Access token claims and JWK sets refuse a member twice, nested ones too, and invalid UTF-8; a token with
  `exp` twice is refused. Session cookie claims refuse unknown members.

# Release go/pep/proxy v0.4.0

### breaking
- `Config.Logger` and `PDPConfig.Logger` receive the proxy's events; nil logs nothing, where the default
  logger was used (TASK-332). zero-pep-proxy passes its logger and logs the configured providers itself.
- Session records refuse unknown members; records written before still open. A later new member needs a
  staged rollout, or older replicas treat those sessions as absent.

### fixed
- A return target that is not UTF-8 falls back to `/` instead of failing the login start.
- `writeJSON` answers 500 when a value cannot be encoded, instead of an empty body.

# Release go/zaddy v0.8.0

### changes
- Caddy v2.11.9; pep v0.28.0, so the enforcer configuration refuses unknown members.

# Release go/metsubushi v0.3.0

### added
- `GET /` answers the `/api/info` JSON unless `Accept` names `text/html`, which gets the page; both carry
  `Vary: Accept` (TASK-336).

# Release go/pdp v0.24.0

### breaking
- `authzserver.NewFromConfigFile` is gone; `New` always refused what it built (TASK-312).
- `Config.OIDFKeys` loads the relying party's keys: zero-pdp reads one PEM key per file
  (`key_pem_path`, `cert_pem_path`); an inline `jwk`, a `jwk_path` and RSA keys are refused at start
  (TASK-317). `Config.OIDFDocuments` keeps the federation's signed documents, in zero-pdp the kv
  store (TASK-293).
- The entity statement must carry what gemSpec_IDP_FD Tabelle 4, A_27505 and A_27585 require of a
  relying party (`organization_name`, `keywords`, `contacts`, `ti_features_supported`, https
  redirect URIs); the start stops when it cannot be signed (TASK-315).

### fixed
- A pushed `request_uri` and an authorization code are good once, also across replicas (TASK-316).

### changes
- Dependencies bumped: go-jose v4.1.9, go.yaml.in/yaml/v4 v4.0.0, pgx v5.13.0, golang.org/x
  crypto v0.59.0, sync v0.25.0, text v0.44.0; openid v0.54.0, oidf v0.52.0.

### verified
- `just check` across all Go modules passed on 62a5f58a, with zaddy's bump checked on its own
  (lint, vuln, tests); `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- kv on Postgres (`go test ./kv/postgres`, Postgres 17) passed on 51a0bb83.
- PDP end to end (`just pdp-e2e`) passed on 51a0bb83 against a local zero-pdp: 9 passed; federation
  PAR, cross-client introspection and the entity statement checks skipped for lack of their
  variables. The two entity statement checks passed against a zero-pdp with a federation
  configured (the reference federation's relying party `directory-ref`).
- PDP HITL was waived by the maintainer on 2026-11-15. The federation login leg, oidf v0.52.0, passed
  live through TK RU2 in zero-pep-proxy v0.3.0 on zerobin; zero-pdp's own login was not run.

# Release go/pep/proxy v0.3.0

### breaking
- The relying party's key files hold one PEM key each (`key_pem_path`, `cert_pem_path`); an inline
  `jwk` or a `jwk_path` is refused at start, and so is an RSA key (TASK-317).
- The entity statement must carry what gemSpec_IDP_FD Tabelle 4 and A_27505 require of every
  relying party: `organization_name`, `keywords` with `product_type:` and `product_type_version:`,
  `contacts` and `ti_features_supported`; every `redirect_uris` entry is https without query or
  fragment (A_27585). A configuration without them is refused at start (TASK-315).

### added
- The federation's signed documents are kept in the PEP's kv store, so replicas share them; each is
  verified again when read (TASK-293).
- Only IDPs on the federation master's list are resolved, and the ID token is judged by `acr`,
  `amr` and the claims asked for (oidf v0.52.0).

### verified
- `just check` across all Go modules passed on the branch merged at d8f24089; later commits change
  only go.mod pins and the backlog. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- The OpenID Federation suite (`just oidf-test`) passed on 2026-11-15 against
  https://app-ref.federationmaster.de, on 51a0bb83.
- kv on Postgres (`go test ./kv/postgres`, Postgres 17) passed on 2026-11-15, on 51a0bb83.
- A live login through TK RU2 (decoupled) passed on 2026-11-15 on zerobin, image
  `spilikin/zero-pep-proxy:0.3.0-dev.51a0bb8`.

# Release go/oidf v0.52.0

### breaking
- `New(ctx, cfg, keys)` builds the relying party from `Keys`: a `crypto.Signer` for the federation
  key, a `KeyAgreement` (ECDH) for the ID token key and a `tls.Certificate` for mutual TLS, each
  P-256 with its kid. The library reads no file: `NewRelyingParty` and `KeyConfig` are gone, and
  `Kind(apiKey, documents, keys, built)` takes the host's key loader for `KeyFiles` (TASK-315,
  TASK-317).
- Every fetch takes a context: `NewOpenidFederation`, `FetchIdpList`, `FetchEntityStatement` and
  `FetchSignedJwks` take it first.
- `RelyingPartyConfig.Documents` is required: a store of the federation's signed documents, which
  the host wires (`MemoryDocuments` for tests and a single replica) (TASK-293).
- `AddEntityStatementHook` takes a hook that returns an error; a failing hook fails signing.
- The statement's required members (Tabelle 4, A_27505, A_27585) are refused when missing, and so
  is a gated development master without an API key (`ErrAPIKeyRequired`, TASK-322).
- `CodeChallengeMethod` and `OpenidProvider` are gone.

### added
- `RelyingParty.Client(ctx, issuer)` admits only IDPs on the federation master's signed list
  (A_25449), before any request to the issuer; `ExchangeIdentity` returns an `Identity` and refuses
  a lower `acr` than asked, a missing `amr` and missing essential claims (A_28484, A_22860-02).
  `Identity` and `Personal` redact the personal claims in `fmt` and `slog`.
- An unknown kid or ID token version refetches the IDP's statement once, rate-limited (A_22861).
- The entity statement is signed once and served as bytes, with ETag, `If-None-Match` and
  `Cache-Control`; it is signed again after an hour or on `Refresh(ctx)` (A_28857).
- Every value sent to or received from an IDP is checked against its grammar first and refused,
  never repaired (servers.md rule 28, TASK-320); fuzz targets cover each entry point.
- `oidftest`, an in-process test federation with a master and one IDP; `just mod-check` keeps it out
  of non-test packages.

### verified
- `just check` across all Go modules passed on the branch merged at d8f24089; later commits change
  only go.mod pins and the backlog. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- The OpenID Federation suite (`just oidf-test`) and `TestNewAtALiveFederationMaster` passed on
  2026-11-15 against https://app-ref.federationmaster.de, on 51a0bb83.
- A live login through TK RU2 passed on zerobin on 2026-11-15 (see go/pep/proxy v0.3.0).

# Release go/openid v0.54.0

### breaking
- `AuthorizationQuery` returns an error: `Login` carries per-login `Scopes`, `ACRValues` and the
  OIDC `Claims` request parameter, which are checked before they are sent (TASK-296).
- `NewClient` and `FetchDiscoveryDocument` take a context first.
- JSON from the network is read with encoding/json/v2 under size, depth and member limits;
  duplicate members and invalid UTF-8 are refused (servers.md rule 28, TASK-320).

### added
- `IDTokenChecks.ACRValues`: the plain OIDC client refuses an `acr` it did not ask for
  (`ErrACRNotRequested`, TASK-318).
- `CheckAuthorizationCode`, `CheckProtectedHeader`, `ParseErrorResponse`, `UnmarshalObject` and
  `CheckJSONObject` for hosts that check what they receive.

### fixed
- The ID token check logs nothing through the default logger (TASK-317).

### verified
- `just check` across all Go modules passed on the branch merged at d8f24089; later commits change
  only go.mod pins and the backlog. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- The development guide lists no gated suite as required for `openid`; its use by oidf passed the
  live runs listed there.

# Release go/pkcs12 v1.0.0-rc.3

### changes
- A decrypted or plain key bag yields a key only when it is one DER PrivateKeyInfo (RFC 5958); BER
  inside a key bag is normalised to DER first (spec/pkcs12 P12-041, TASK-326). A wrong password on a
  file without MAC no longer returns a key by chance; it fails as a wrong password does with a MAC.
  Both `pkcs12.Decode` and `legacy.Decode` hold to it.

### verified
- `just check` across all Go modules passed on the branch merged at d8f24089; later commits change
  only go.mod pins and the backlog. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- `spec/pkcs12/interop/run.sh` on 2026-11-15, OpenSSL 4.1.0: `pkcs12.Decode` 30 of 30,
  `legacy.Decode` and `ti-pkcs12` 61 of 61, all compared in full.
- The development guide lists no gated suite as required for `pkcs12`.

# Release go/pep/proxy v0.2.1

### fixed
- Gateway routes with `gate: snapshot` ask `Revocations`, as `/oauth2/auth` does: a session that was
  signed out or rotated no longer passes them until its snapshot expires (8 h by default), and a
  revocation check that fails denies. A snapshot route without revocations is refused at start
  (TASK-311).

### verified
- `just check` across all Go modules passed on 889847b6 (the branch merged with main); later
  commits change no Go code. `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`.
- Revocations reaching another replica over Postgres (`PEP_PG_DSN`) passed on db34b723 for v0.2.0;
  this release does not change the revocation store or the bus.

# Release go/dpop v1.0.0-beta.2

### breaking
- `ReplayCache` is `Replays`, `MemoryReplayCache` is `MemoryReplays`, `NewMemoryReplayCache` is
  `NewMemoryReplays`, `ErrReplayCacheFull` is `ErrReplaysFull` and `Config.Replay` is
  `Config.Replays`: an entry lost before it expires lets a proof through twice, so it is no cache
  (TASK-309).
- `Replays.Seen`, `NonceSource.Valid` and `NonceSource.Fresh` take a context and return an error,
  so they can be kept in a store; `Verifier.Verify` takes the request's context first and passes it
  on. An error from either refuses the proof.

### verified
- `just check` across all Go modules passed on db34b723; later commits change only release notes and
  go.mod pins. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.

# Release go/nonce v0.23.0

### breaking
- `Record` is the interface `Redemptions`; its `Seen` reports true for a nonce redeemed before, as
  `dpop.Replays` does, and `New` takes it (TASK-309).
- `Source.Valid` and `Source.Fresh` take a context and return an error, to meet the new
  `dpop.NonceSource`.

### verified
- `just check` across all Go modules passed on db34b723; later commits change only release notes and
  go.mod pins. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.

# Release go/kv v0.2.0

### breaking
- `ReplayCache` and `NewReplayCache` are gone: kv holds nothing of dpop. A host builds its replays
  on `SetIfAbsent`, as zero-pdp does (TASK-309).

### added
- `WithSealedExpiry` seals each record with the time it ends (record format 2), so that whoever
  can write to the store cannot extend a record or put back a deleted one beyond its own lifetime;
  records of format 1 still open (TASK-304).
- `Swapper` replaces a value only while it is still the one a caller read, in memory, Postgres and
  through `NewSealed` (TASK-305).

### verified
- `just check` across all Go modules passed on db34b723; later commits change only release notes and
  go.mod pins. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- kv on Postgres (`TEST_DATABASE_URL`, postgres:18-alpine) passed on db34b723.

# Release go/pep v0.27.0

### breaking
- `WithDPoPReplayCache` is `WithDPoPReplays`, and `Build` refuses a builder without it: the host
  picks the backend, `dpop.NewMemoryReplays` for a single replica (TASK-309).
- On the new dpop: nonce sources and replays receive the request's context.

### verified
- `just check` across all Go modules passed on db34b723; later commits change only release notes and
  go.mod pins. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- kv on Postgres (`TEST_DATABASE_URL`, postgres:18-alpine) passed on db34b723.
- The OpenID Federation suite was waived by the maintainer: this release changes no federation code.

# Release go/pdp v0.23.0

### breaking
- `authzserver.Config` takes `Sessions`, `NonceRedemptions` and `Replays` in place of `Store`, and
  `New` refuses a configuration without them or `NonceKeys` instead of keeping them in its own
  memory; `authzserver` imports no kv (TASK-306). `ErrSessionNotFound` and `DefaultSessionTTL` are
  exported for session stores.
- zero-pdp builds the kv-backed sessions, nonce redemptions and DPoP replays over its one store,
  under the keys used before; without `DATABASE_URL` that store is in memory, with the warning as
  before.

### verified
- `just check` across all Go modules passed on db34b723; later commits change only release notes and
  go.mod pins. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- kv on Postgres (`TEST_DATABASE_URL`, postgres:18-alpine) passed on db34b723.
- PDP end to end (`just pdp-e2e`) passed on db34b723 against a local zero-pdp on a sealed Postgres
  store; federation PAR, cross-client introspection and the entity statement checks skipped for
  lack of their variables. PDP HITL was waived by the maintainer: this release rewires the stores
  and changes no login code.

# Release go/pep/proxy v0.2.0

### breaking
- `Config` takes `Sessions` (a `SessionStore`) and `Revocations` in place of `Store` and `Bus`, and
  `New` refuses a configuration without either instead of keeping them in its own memory;
  `pep/proxy` imports no kv (TASK-307). `ErrSessionNotFound`, `LoginStateTTL` and
  `DefaultSnapshotTTL` are exported for the stores, `MemoryRevocations` and
  `NewMemoryRevocations` for a single replica.
- `Revocations` take a context and return an error; an error from `Revoked` denies the request.
  A revocation holds until the time its snapshot would expire.
- zero-pep-proxy builds the kv-backed sessions and revocations over its one store and bus, under
  the keys and channel used before; without `DATABASE_URL` the revocations are in memory, with a
  warning. It refuses to start when it cannot subscribe to the revocations or load the stored
  ones, where it logged and went on before.

### verified
- `just check` across all Go modules passed on db34b723; later commits change only release notes and
  go.mod pins. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- Revocations reaching another replica over Postgres (`PEP_PG_DSN`) passed on db34b723.

# Release go/zaddy v0.7.0

### changes
- zaddy chooses DPoP replays in memory itself, as pep did before, and warns at start that replay
  detection holds for this replica only (TASK-309).
- zaddy reads its DPoP nonce key file itself, once at provisioning, in the format of kv's keyring,
  and no longer requires kv (TASK-308). A rotated file takes effect with `caddy reload --force`, no longer
  while running. A malformed line, a key not of 32 bytes, a duplicate or invalid ID, or an empty
  file refuses provisioning.

### verified
- `just check` across all Go modules passed on db34b723; later commits change only release notes and
  go.mod pins. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.

# Release go/oidf v0.51.0

### breaking
- The federation API key comes from `api_key_path` in the relying party configuration; the
  `API_KEY` environment variable is no longer read (TASK-195). `AddAPIKeyTransport` takes the key as
  an argument, and `WithAPIKey` is new.
- The key goes only to https hosts below `.dev.gematik.solutions`; `xdev.gematik.solutions` and
  plain http no longer get it.

### fixed
- Mutual TLS keeps the base client's root certificates and minimum TLS version, where it fell back
  to the system's.
- ID tokens are bound to the login by their nonce, and the issuer of ID tokens and entity statements
  is checked; https is required, redirects are refused, reads are bounded, and a signed JWKS needs
  `exp` (go consolidation, PR #86).
- Federation member keys and ID token keys that state no `alg` are accepted, as RFC 7517 allows:
  T-Systems' IdPs in the reference federation publish theirs so. The trust anchor still has to state
  it.

### changes
- go-jose instead of jwx; `go/oauth` is now `go/openid`.

### verified
- `just check` across all Go modules passed on 8d8ccc7; later commits change only go.mod pins and
  Rust. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- The OpenID Federation suite (`just oidf-test`) passed on 2026-11-05, run by the maintainer.

# Release go/idpd v0.1.0

The first release under this name: the relying party of the gematik IDP-Dienst, formerly the
untagged `go/gemidp`.

### features
- The IDP-Dienst's certificates are verified: the discovery signer before its key is used, and
  `PuK_IDP_SIG` on every fetch, with the idpd-sig profile and hard-fail OCSP, against the bundle
  `ti pki trust export` writes (`trust_bundle_path`) or material it downloads itself
  (`trust_fetch`). There is no client without trust material (TASK-171, TASK-176, TASK-190).
- The signed discovery document must name the IDP asked as its issuer (TASK-194).

### changes
- Renamed from gemidp everywhere an operator sees it: the `idpd:` YAML key, `PEP_IDPD_*`, `IDPD_*`
  in the gated tests and `/idpd-callback`.

### verified
- `just check` across all Go modules passed on 8d8ccc7; later commits change only go.mod pins and
  Rust. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- The idpd suites passed on 2026-11-05, run by the maintainer: the IDP certificates, the trust
  download and the SMC-B login.

# Release go/pep v0.26.0

### breaking
- go-jose instead of jwx: verification is stricter. A token with no `alg`, one whose `alg` differs
  from its key's, HS256 with an oct key in a set, `crit` headers and nested JWS are refused.
- `pep` depends on `dpop` alone; DPoP is RFC 9449 on go-jose (TASK-95).

### features
- Resource server DPoP nonces: `Builder.WithDPoPNonces` makes an `authorization_dpop` enforcer with
  `nonce_required` check them, answer 401 `use_dpop_nonce` with a `DPoP-Nonce`, and hand out the
  next nonce on success (RFC 9449 Sections 8 and 9, TASK-131). Without a source, `nonce_required`
  still refuses with `internal_error`.
- `WithDPoPReplayCache` takes a replay cache the replicas share.

### fixed
- An invalid token is answered 401; no secret, token or session ID reaches a log (TASK-185).

### verified
- `just check` across all Go modules passed on 8d8ccc7; later commits change only go.mod pins and
  Rust. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- The OpenID Federation suite (`just oidf-test`) passed on 2026-11-05, run by the maintainer.

# Release go/pep/proxy v0.1.0

The first release of the reverse proxy and forward-auth gate, `zero-pep-proxy`, now its own module.

### features
- Logins at OpenID Connect providers, the gematik IDP-Dienst (`PEP_IDPD_*`) and OpenID Federation
  (`PEP_OIDF_RP_CONFIG_PATH`), with sessions in a sealed kv store (`PEP_SESSION_STORE_KEY_PATH`).

### security
- Browsers see generic text for failed logins, and the detail goes to the log with the request's
  code and state removed; an identity provider's error is no longer reflected (TASK-193).
- The login state is kept under a hash in the store (TASK-106).
- Every server bounds slow clients (10 s header, 120 s idle) and drains for up to 25 s on SIGTERM.

### verified
- `just check` across all Go modules passed on 8d8ccc7; later commits change only go.mod pins and
  Rust. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- The development guide lists no gated suite as required for `pep/proxy`.

# Release go/zaddy v0.6.0

### features
- DPoP nonces for `nonce_required`, sealed under the keyring `dpop_nonce_keyring_path` names in the
  `pep` block, or under a key of the process alone, with a warning (TASK-131).

### changes
- On `pep` v0.26.0: go-jose instead of jwx, stricter token verification.

### verified
- `just check` across all Go modules passed on 8d8ccc7; later commits change only go.mod pins and
  Rust. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- The development guide lists no gated suite as required for `zaddy`.

# Release go/epa v0.25.0

### breaking
- zero-epa takes its settings from flags; viper's undocumented `PDP_` environment prefix is gone.
  `zero-epa version` is gone; the portal shows the version.
- Proxy names are limited to `A-Z a-z 0-9 . _ -`, and an empty `proxies` list is refused.
- The image runs as `65532:65532`; a volume over `/var/cache/ti` needs `fsGroup` 65532 (TASK-197).

### security
- Only the known providers are reached: another number is 404 before any login (TASK-181).
- No panic or exit on hostile VAU messages; forwarded bodies are closed (TASK-188).
- The entitlement JWT, headers, the authorization and code URLs and KVNRs stay out of the proxy's
  log, and `zero-epa config` prints secrets redacted (TASK-185).
- A production channel carries the production environment byte (TASK-180).
- One provider's slow login no longer holds the others (TASK-203).

### changes
- http.ServeMux instead of echo, explicit configuration validation instead of validator, slog
  instead of console-slog, go.yaml.in/yaml/v3 only; go.mod keeps 4 indirect dependencies of 27
  (TASK-91 to TASK-94).

### verified
- `just check` across all Go modules passed on 8d8ccc7; later commits change only go.mod pins and
  Rust. `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`.
- ePA connect and ePA entitlement passed on 2026-11-05, run by the maintainer; the image ran a
  probe against dev as the non-root user (TASK-197).

# Release go/openid v0.53.0

### breaking
- Discovery is https only: an issuer, or an authorization, token, JWKS, userinfo or revocation
  endpoint in the discovery document, that is not an https URL is refused (OpenID Connect Discovery
  1.0 section 3, TASK-194). A local provider over plain http no longer works.

### verified
- `just check` across all Go modules passed on 8d8ccc7; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`. The development guide lists no gated suite as required for this module.

# Release go/metsubushi v0.2.2

### changes
- Built with golang:1.27, as `go.work` requires; lint findings cleared. No behaviour change.

### verified
- `just check` across all Go modules passed on 8d8ccc7; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`. The development guide lists no gated suite as required for this module.

# Release go/pkcs12 v1.0.0-rc.2

### changes
- One decode spends at most 10,000,000 iterations on key derivation, all its derivations
  together: the MAC and each PBKDF2 once, each PKCS#12 PBE twice (key and IV), checked before each
  derivation (spec/pkcs12 P12-036, TASK-158). A crafted file of many bags no longer costs
  10,000,000 iterations per bag; it fails with `ErrLimitExceeded`. Both `pkcs12.Decode` and
  `legacy.Decode` keep one budget per call, and `VerifyMAC` one of its own. Producers use at most
  102,400 per count, so ordinary files are far below the budget.

### verified
- `just check` across all Go modules passed on ee1439e, which holds this change; `api-lint` was
  skipped without `GEMATIK_API_TOOLS_DIR`.
- `spec/pkcs12/interop/run.sh` on 2026-11-05, OpenSSL 4.1.0: `pkcs12.Decode` 29 of 29,
  `legacy.Decode` and `ti-pkcs12` 57 of 57, all compared in full. OpenSSL, pyca/cryptography 50.0.2
  and the JDK decode the new over-budget case, as they have no such budget.
- The development guide lists no gated suite as required for `pkcs12`.

### known limits
- `PFX`, `ContentInfo`, `MacData` and `DigestInfo` are aliases of an internal package, and their
  identifiers stay `asn1.ObjectIdentifier`.
- Keys and passwords are not wiped from memory, unlike `ti-pkcs12`.

# Release go/kv v0.1.0

### breaking
- `Store` gains `SetIfAbsent`, and loses `GetItem`; `Item` and `Entry.Metadata` are gone. The Postgres
  column stays, so that older replicas keep working during an upgrade.

### features
- `NewSealed` encrypts and authenticates every value, bound to its key, purpose and key ID, with key IDs
  for rotation without a restart; `Keyring`, `ParseKeyring` and `LoadKeyring` hold the keys.
- `ReplayCache`, and `Reap` to run `Cleanup` at an interval.

### verified
- `just check` across all modules passed on be5aceb; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`.
- The Postgres suite passed on 2026-11-03 against a throwaway `postgres:17-alpine`: 12 tests.
- The tag is on `chore/go-consolidation`, not yet on `main`.

# Release go/nonce v0.22.0

### breaking
- Nonces are sealed values with an expiry, so issuing one writes nothing. `Service` is now a type made by
  `New`, and `Redeem` takes a context. `NewKVService`, `HashicorpNonceService` and `Options` are gone.
- Single use holds through a `Record` on acceptance, and a store outage fails closed.

### features
- `Source`, from `NewSource`, for nonces that are only checked for validity, and `NewEphemeralKeys`.

### verified
- `just check` across all modules passed on be5aceb; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`. The development guide lists no gated suite as required for `nonce`.
- The tag is on `chore/go-consolidation`, not yet on `main`.

# Release go/openid v0.52.0

The first release of `go/openid`, which takes over from `go/oauth`, whose last tag is v0.51.0 and stays
resolvable. The number continues from it.

### breaking, for a port from go/oauth
- A new module path: the `oidc` package is the root of `go/openid`, with the PKCE and assertion names in
  it, and `oauth/providers` is `openid/providers`. The `oidc` provider type and YAML key stay.
- JOSE is go-jose, not jwx, so keys in the API are `jose.JSONWebKey` and `jose.JSONWebKeySet`.

### verified
- `just check` across all modules passed on be5aceb; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`. The development guide lists no gated suite as required for `openid`.
- The tag is on `chore/go-consolidation`, not yet on `main`.

# Release go/tipki v0.31.1

### changes
- Requires `go/brainpool` v1.3.0 by its tag instead of a pseudo-version. The code is that of v0.31.0.

### verified
- `just check` across all modules passed; `api-lint` was skipped without `GEMATIK_API_TOOLS_DIR`. The
  development guide lists no gated suite as required for `tipki`.
- `just idpd-trust-fetch-test` and `just idpd-smcb-test` failed on 2026-11-03: the reference OCSP
  responder answers unknown for the IDP's `disc.ru.idp` certificate. c736b56, on which both passed
  earlier that day, now fails the same way, so this is not this release's doing.
- The tag is on `chore/go-consolidation`, not yet on `main`.

# Release go/pkcs12 v1.0.0-rc.1

The release candidate for a stable API. The exported names are pinned by a test, so adding one is a
decision, and `pkcs12` is an active module again. Open before v1.0.0: see known limits.

### breaking
- Removed from `pkcs12`: `ParseAuthenticatedSafe`, `ParseSafeContents`, `ParseCertBag`,
  `ParseEncryptedPrivateKeyInfo`, `ParseEncryptionAlgorithm`, `DecryptPBES2`, `DecryptLegacyPBE`,
  `DecryptEncryptedData`, `DecryptShroudedKeyBag`, `GetFriendlyName`, `GetLocalKeyID`,
  `ErrInvalidMAC`, the ASN.1 types behind them, and the OIDs `EncodeOptions` does not take.
- Removed from `pkcs12/legacy`: `ConvertWithOpenSSL`, `IsBER` and its OIDs. The packages
  `legacy/ber` and `legacy/rc2` are internal now.
- `EncodeOptions.KeyEncryption`, `CertEncryption` and `MacAlgorithm`, and the OIDs that go with
  them, are `crypto/x509.OID`. An empty `CertEncryption` writes plain certificates, as nil did.

### features
- `legacy.Parse` reads the outer structure of a file in DER or BER, so that a caller of `legacy` can
  insist on a MAC too.

### verified
- `just check` across all modules passed on the tree of ba166e7; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`. The development guide lists no gated suite as required for `pkcs12`.
- `spec/pkcs12/interop/run.sh` on 2026-11-03, OpenSSL 4.1.0: `legacy.Decode` and `ti-pkcs12` 56 of 56,
  `pkcs12.Decode` 28 of 28, all compared in full. The committed `matrix.md` is of an earlier run.
- A file written by `pkcs12.Encode` read in `ti-pkcs12` and `openssl pkcs12 -info`, and one written by
  `ti_pkcs12::encode` read in `pkcs12.Decode`. These were one-off runs: the corpus covers decoders only.

### known limits
- `PFX`, `ContentInfo`, `MacData` and `DigestInfo` are aliases of an internal package, and their
  identifiers stay `asn1.ObjectIdentifier`.
- A crafted file can cost seconds per bag: the iteration limit is per count, not per file (TASK-158).
- Keys and passwords are not wiped from memory, unlike `ti-pkcs12`.
- The tag is on `chore/go-consolidation`, not yet on `main`.

# Release go/brainpool v1.3.0

### fixed
- `josebp` writes a JWK's coordinates at the curve's full length, as RFC 7518 requires (TASK-189).

### changes
- The module is active again; `go/tipki`'s trust path parses and verifies through it.

### verified
- `just check` across all modules passed on the tree of ba166e7; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`. The development guide lists no gated suite as required for `brainpool`.
- The tag is on `chore/go-consolidation`, not yet on `main`.

# Release go/tipki v0.31.0

### breaking
- The `hci-aut` profile checks revocation hard-fail, like every other profile: an SMC-B whose OCSP
  answer cannot be had is refused under it, also under a configured soft-fail. An OCSP outage now
  blocks what this profile validates. A configured `disabled` still disables.
- `Finding.Code` and `OCSPError.Code` are of the new type `ErrorCode`, not `string`. Comparing with a
  literal still compiles; concatenating needs `string(code)`. `TSLError.Code` stays a string.

### features
- `ErrorCode` has a constant for each of `ti-pki`'s 25 codes, such as `CodePolicyMismatch`, and
  `ErrorCodes` lists them. `CodeProfileNotDetected` and `CodeProfileAmbiguous` complete that list:
  no finding uses them, since `SelectForCert` reports those cases itself.
- A README.

### verified
- `just check` across all modules passed on c736b56; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`. The development guide lists no gated suite as required for `tipki`.
- Run on 2026-11-03 through `idpd`, against this code: `just idpd-trust-fetch-test`, with a live
  TSL of the reference environment (sequence 10717), and `just idpd-smcb-test`.
- The corpus changed in 4 of 6104 verdicts, all `hci-aut` under soft-fail with the responder
  unavailable: 3 went from valid to invalid, and 1 stayed invalid with `ocsp_unavailable` in place of
  `role_oid_missing`.

### known limits
- As in v0.30.0: `idpd`, `pdp` and `pep/proxy` still pin `tipki` by pseudo-version until the next
  `just sync`, `ti-pki`'s matching changes are unreleased, and the tag is on
  `chore/go-consolidation`, not yet on `main`.
- A `Finding` made with a literal code still compiles; a test reads the source for that.

# Release go/tipki v0.30.0

The first release of `go/tipki`, the native TI trust path held to Rust's `ti-pki` through `spec/`. It
takes over from `go/gempki`, whose last tag is v0.23.1 and stays resolvable; the number starts at
0.30.0 to move clearly on from it.

### breaking, for a port from go/gempki
- A new module path and new names, such as `Admission` for `ParseAdmissionStatement`,
  `ProfessionOIDs` for `ProfessionOids` and `CertHciAut` for `CertTypeHciAUT`.
- `DetectCertificateType` returns `(type, bool)`. `IsKnownCertificateType`, `CheckRoleOID` and
  `ValidationError` are gone.
- Identifiers are `crypto/x509.OID`, not `asn1.ObjectIdentifier`: the `oid` tables, `Lookup`,
  `Format`, `CertificateType.OID`, `Spec`, `ProfessionOIDs`, `RequiredRoleOIDs`, `TypeOIDs` and
  `CATypes`. An `x509.OID` has no `==` and is no map key; compare with `Equal`, or `EqualASN1OID`
  against what the standard library hands over as `asn1.ObjectIdentifier`.
- `Admission` is stricter: it refuses trailing bytes, a registration number that is not
  PrintableString, and malformed profession items.
- An eGK AUT or ENC certificate without a type OID stays undetected, because its pseudonymous
  sibling looks the same.

### features
- `oid.Parse` reads an identifier in its canonical dotted form, and refuses what
  `x509.ParseOID` would read as another identifier, such as 1.2.030 for 1.2.30. `oid.MustParse` is
  for identifiers in source.
- The tables follow gemSpec_OID V3.26.0: `TechRoleZETAPrvApprov` is added and ZETA Guard is on
  `C.FD.AUT` only, like `ti-pki`.

### fixes
- A TSL's `ExtensionOID` that is not in canonical form is refused.
- An empty OID, which an unknown certificate type has, is listed nowhere.

### verified
- `just check` across all modules passed on 48c3e74; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`. The development guide lists no gated suite as required for `tipki`.
- Run on 2026-11-03 through `idpd`, against this code: `just idpd-trust-fetch-test`, with a live
  TSL of the reference environment (sequence 10717), and `just idpd-smcb-test`.

### known limits
- `idpd`, `pdp` and `pep/proxy` still pin `tipki` by pseudo-version until the next `just sync`, so
  their builds outside the workspace do not use this release yet.
- `ti-pki`'s matching table change is unreleased: it ships with that crate's next version.
- The tag is on `chore/go-consolidation`, not yet on `main`.

# Release go/epa v0.24.1

### features
- The first page shows TI services and all proxies in two compact columns, names the providers
  IBM, RISE and EY, and refreshes the proxies every 5 seconds. Rounds do not overlap and a hidden
  tab polls nothing.

### changes
- `GET /status` goes through a guard, because checking a provider without a session opens one:
  callers share one result for 5 seconds, and a failed provider reports its last error for 60
  seconds without being contacted. A failure can so stay visible for up to a minute after the
  provider recovered.

### verified
- `just check` across all modules passed on 26c1402; `api-lint` was skipped without
  `GEMATIK_API_TOOLS_DIR`.
- `TestEPA_Connect` ran on 2026-11-03 on epa.t20r.cloud, built from 26c1402 with this version.
  ref passed. dev failed once at provider 1 with `TLS handshake timeout`, before the code this
  release changes, then passed three times in a row. The same host also timed out in the running
  proxy's logs that day, so this reads as that endpoint being intermittent; it was not proven.

### known limits
- Opening a session holds the session manager's lock through the whole login, so a slow login at
  one provider delays the proxy's others (TASK-203).
- The guard covers the status endpoint only: other calls still try to open a session at a
  provider that is down.
- As in v0.24.0: nothing checks at start that the version fits `x-useragent`, `TestEPA_Connect`
  and `ti` 0.5.0 do not cover provider 3, and the image runs as root (TASK-197).

# Release go/epa v0.24.0

### features
- The first page of the portal shows whether the TI services answer, per environment the
  proxies use and per access path, through the new `GET /api/probe`. It runs `ti probe`, shares
  one run per environment and reuses the result for a minute. This says the services answer,
  not that they can be trusted: `ti` does not verify TLS for it.

### changes
- Provider 4 is left out of the providers a proxy talks to until it works.
- The image downloads `ti` 0.5.0 from its GitHub release, pinned by SHA-256, instead of building
  it.
- `github.com/google/uuid` and `github.com/segmentio/ksuid` are replaced by the standard library,
  `golang.org/x/crypto` is no longer a direct dependency.

### fixes
- The portal's `esc()` escapes quotes, since its results also go into HTML attributes.
- The VAU key derivation's input is kept in its own buffer.

### verified
- `TestEPA_Connect` (`just epa-connect-test`) passed on 2026-11-03 against dev and ref: VAU,
  authorization, record status and consent at providers 1 and 2. It ran on epa.t20r.cloud,
  built from 3b23a28 with this version, with an SMC-B identity of that server.
- The running proxy opened sessions at providers 1 to 3 in dev and at 1 and 2 in ref.

### known limits
- A build's version goes into `x-useragent`, where the aggregators allow at most 15 characters:
  a longer `VERSION` build argument, such as `0.23.1-dev.3b23a28`, makes every provider refuse
  the VAU handshake. Nothing checks this at start yet.
- ref's provider 3 could not be reached: `epa-as-3.ref.epa4all.de` did not resolve.
- `TestEPA_Connect` covers providers 1 and 2 only, and `ti` 0.5.0 probes `epa-1` and `epa-2` only,
  so the first page says nothing about provider 3.
- The image still runs as root (TASK-197).

# Release go/dpop v1.0.0-beta.1

A rewrite against [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) on go-jose v4; the first
release with a stable API in view. `TRACEABILITY.md` maps every normative statement the module
implements to the tests that prove it.

### breaking
- New API. Client: `Key` (`NewKey`, `NewKeyFromSigner` over a `crypto.Signer`), `Key.Proof`,
  `Key.Sign`, `Key.Thumbprint`, `AccessTokenHash`. Server: `Verifier` (`NewVerifier`, `Config`),
  `Verifier.Verify(header, Request)`, `AccessToken`, `Error` with `WriteTokenError`,
  `Verifier.WriteChallenge`, `Verifier.Challenge`, `SetNonce`. `PrivateKey`, `FromJWK`,
  `NewBuilder`, `DPoP`, `Parse`, `ParseRequest`, `ParseOptions`, `SignRequest`, `DPoPError`,
  `CalculateAccessTokenHash` and `DPoPHeaderName` are gone.
- The expected URI is the server's own (`Request.URI`); `Host` and `X-Forwarded-Proto` are no
  longer used to rebuild it.

### features
- Every check of Section 4.3: one DPoP header, a single token68 JWT, required claims read by
  exact name and type, `typ` `dpop+jwt`, an allowlist of asymmetric algorithms (`none` and MAC
  cannot be configured), signature by the embedded `jwk`, no private key in it, `htm`, `htu`
  after RFC 3986 normalization without query and fragment, the server nonce, the `iat` window
  in both directions, `ath` and the key binding of the access token.
- Grant binding by thumbprint (`dpop_jkt`, Section 10); replay detection through a
  `ReplayCache` keyed by a SHA-256 of key, `htu` and `jti` (Section 11.1), with a bounded
  `MemoryReplayCache` that fails closed; server nonces through a `NonceSource` (Sections 8, 9).
- Responses as the RFC prescribes: 400 with an RFC 6749 error body and `DPoP-Nonce` for
  authorization servers, 401 with a `WWW-Authenticate: DPoP` challenge carrying `algs` for
  resource servers, uncacheable when a nonce is sent.
- Proofs signed through `crypto.Signer` with ECDSA P-256/384/521 and Ed25519 keys; `jti` from
  130 random bits.
- Time from a `Clock`; the module never reads the system clock itself.
- Known-answer tests from the RFC's own examples (Figures 2, 7, 13, 14; the `jkt` of Section
  6.1), one test per check, fuzz targets for the verifier, URI normalization and credentials.

### changed
- Dependencies: go-jose v4 only; lestrrat-go/jwx and its modules are gone.

# Release go/brainpool v1.2.0

### breaking
- `josebp.JWT.HeadersJson` and `PayloadJson` are renamed to `HeadersJSON` and `PayloadJSON`;
  `josebp.JSONWebKey.Algortihm` is renamed to `Algorithm`. The JSON encoding of a JWK is unchanged.

### fixed
- `josebp.ParseToken` with `WithKey` no longer panics on a signature that is shorter than the
  curve requires; a signature of the wrong length is an error.

### changed
- Tests use the standard library only; testify, and with it go.yaml.in/yaml/v3, is no longer a
  dependency.
- Clean under the workspace golangci-lint configuration; doc comments for the exported josebp API.
- update golang.org/x/crypto to v0.58.0

# Release go/pkcs12 v0.100.0

### features
- `legacy.Decode` reads BER-encoded files and RC2-40/128, two-key Triple DES and DES-EDE3-CBC
  in PBES2 in pure Go; no OpenSSL subprocess any more. New subpackages `legacy/ber` (BER to DER)
  and `legacy/rc2` (RFC 2268).
- `ErrLimitExceeded`: iteration counts above 10,000,000 are refused before any key derivation.
- MAC with SHA-224; friendly names with UTF-16 surrogate pairs; passwords outside the BMP
  encoded as surrogate pairs, as OpenSSL and Java do.
- Language-neutral specification, generated conformance corpus and interoperability matrix in
  `spec/pkcs12`.

### fixed
- An unknown PBKDF2 PRF fails with `ErrUnsupportedAlgorithm` instead of falling back to SHA-1.
- `EncodeWithOptions` no longer modifies the caller's options, honours `CertEncryption`
  (certificates are now encrypted by default, as OpenSSL does) and writes `hmacWithSHA*` as
  PBKDF2 PRF instead of the digest OID. Files written by earlier versions stay readable.
- Trailing data, unsupported public-key modes and unknown safe content types are rejected
  instead of ignored.

### changed
- `legacy.ConvertWithOpenSSL` is deprecated and converts in Go.
- Test fixtures with private keys removed; keys are generated per test run.
- License headers in every source file.
- update golang.org/x/crypto to v0.58.0

This lab project ist yet to yield a first release. Stay tuned!

**Every module — library and command — is versioned solely by its own git tag**
`go/<module>/vX.Y.Z`, bumped only when that module changes. There is no shared version and
no version variables. See the [Development & Release Guide](./go/docs/development.md) for the
step-by-step workflow.

### Local development (go.work)

The tracked `go.work` workspace resolves every in-repo module from its local source. Edit any
library (e.g. `brainpool`) and the change is immediately used by every command (e.g. `zero-epa`)
when you build, test, or run inside the workspace — no tags, no go.mod edits.

### Versions come from git tags

Each module's version is its latest `go/<module>/vX.Y.Z` tag. `go install <cmd>@vX.Y.Z`
reports its version automatically (Go embeds the module version in the build info); local
and Docker builds stamp it from `git describe` (clean `0.20.2` on a tag, `0.20.2-3-g…` past
it, `dev` when untagged). Manage with `just versions`, `just changed`, and
`just tag <module> <version>`.

Commands are installable directly (the `@` takes the bare semver; Go maps the `go/<mod>`
subdirectory to the tag):

```
go install github.com/gematik/zero-lab/go/epa/cmd/zero-epa@v0.20.2
go install github.com/gematik/zero-lab/go/pdp/cmd/zero-pdp@v0.22.2
```

The `ti` command-line tool is the Rust one (`rust/ti-cli`, `cd rust && just install`); the
Go `ti` and `kon` modules are archived at `go/ti/v0.23.4` and `go/kon/v0.21.4`. `gempki` is archived at `go/gempki/v0.23.1`; its successor is the Rust `ti-pki`, and the tag keeps it `go get`-able for external consumers.

`zero-caddy` combines its version with the upstream Caddy version as SemVer build metadata,
e.g. the binary reports `zero-caddy 0.20.2+caddy2.11.4` and the Docker image is tagged
`zero-caddy:0.20.2-caddy2.11.4` (`+` is illegal in Docker tags).

### Releasing a change

A tagged build (`go install`, tag-pinned Docker) runs **outside** the workspace, so a command
resolves libraries from its `go.mod`. To make a tagged build pick up a library change:

1. Edit the library; build/test/run locally (go.work uses it directly).
2. Commit and **push** the change.
3. `just sync` — repins every in-repo `require` to the branch tip (records the pushed
   commits' pseudo-versions). Commit and push the `go.mod`/`go.sum` updates.
4. `just tag <module> <version>` for each changed module (use `just changed`), then
   `just push-tags`.
5. `go install …/<cmd>@<tag>` now builds the command at its tag with the updated library code.

`just tidy` only syncs `go.mod`/`go.sum` to imports (no version changes). `just upgrade`
deliberately bumps external dependencies; after running it, re-run `just sync` before tagging.

If `proxy.golang.org` 404s a freshly pushed tag (negative cache), set
`go env -w GOPRIVATE=github.com/gematik/zero-lab` to install via direct VCS fetch.
