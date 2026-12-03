# A central test HSM, sidecars as connectors

One HSM for development and test operation, and `hsm-proxy` sidecars that only connect to it,
as they connect to a vendor's network HSM in production: the keys are provisioned once, every
sidecar finds them, none makes any (TASK-478). Never production.

```
hsm (one container)                          provision (once)          sidecar-a, sidecar-b, …
  SoftHSM2 2.7.0                               hsm-provision             hsm-proxy, unchanged
  └─ p11-kit server 0.26.6, ONE process        └─ p11-kit-client.so      └─ p11-kit-client.so (by SHA-256)
       unix:/run/p11/hsm.sock  ◄──────────────────── volume p11 ─────────────────┘
  tokens in a volume (they outlive a restart)  PIN → volume pin ──────► read-only
```

- **One process holds the token.** `p11-kit server` loads SoftHSM2 once and serves it on a Unix
  socket; every connector loads `p11-kit-client.so`, which forwards each PKCS#11 call there
  (`P11_KIT_SERVER_ADDRESS`). So all sidecars see the same keys, and SoftHSM2's file store has
  one writer.
- **The sidecar is unchanged:** another module path and its SHA-256, as for a vendor's module.
- **No network:** every container runs with `network_mode: none`; the socket is the only way to
  the HSM.
- **Everything may be redistributed** (SoftHSM2 BSD-2-Clause, p11-kit BSD-3-Clause), so this
  can run in a shared test environment and in public CI, unlike a vendor's simulator.
- Both images are distroless on bookworm (about 10 MB each); `p11-kit-client.so` is built on the
  production image's base and can be mounted into it as well.

## Running

```console
just hsm-proxy-test-hsm      # build, start, provision once, two sidecars; check and tear down
```

The recipe starts the compose project, checks that what one sidecar signs or encrypts the other
verifies or decrypts (`tests/shared_pkcs11.rs`), runs the suites against a token through
`p11-kit-client.so`, and removes containers and volumes. To keep it running, from `rust/`:

```console
P11_KIT_CLIENT_SHA256=<sha256 of p11-kit-client.so in hsm-proxy-connector:local> \
  docker compose -f ti-hsm-proxy/test-hsm/compose.yaml up -d --wait
```

A workload reaches a sidecar on its socket in the volume `socket-a` or `socket-b`.

## What p11-kit is, and what that means here

p11-kit (p11-glue, freedesktop) integrates PKCS#11 into a Linux system: modules found through
configuration, one module shared by several libraries in a process, `p11-kit-proxy.so`, PKCS#11
URIs, the system trust store as a module. Its remoting (`p11-kit server`, `p11-kit-client.so`)
forwards a module to trusted processes: a smart card over `ssh` to a server, a token into a
container or a VM. Its transports are a Unix socket, `exec` (stdin and stdout) and VSOCK, not TCP;
its RPC authenticates nobody, so who reaches the socket uses the token.

So a socket shared on one host (compose, one pod, one node) is what p11-kit is made for. One test
HSM for sidecars on several hosts would stretch it: access control, reachability and robustness
would be ours to put in front (stage 2, below).

## Findings (2026-12-03, linux/arm64, natively on an M3 Pro)

| Area | Finding |
|---|---|
| AES-GCM over the RPC | `CKM_AES_GCM` with associated data crosses: its parameters are serialised (`rpc-mechanism.c` of 0.26.6; also in Debian trixie's 0.25.5) |
| Return codes | passed through unchanged (`rpc-server.c`, `rpc-client.c` read). A tag that does not verify is `CKR_ENCRYPTED_DATA_INVALID` with SoftHSM2 2.7.0, but `CKR_GENERAL_ERROR` with SoftHSM2 2.6.1, Debian's: that is SoftHSM2's, shown in process without p11-kit, and why the image builds 2.7.0 |
| The suites | through `p11-kit-client.so`: token 15/15, grpc 8/8, recovery 1/1, tcp 2/2; two sidecars serve the same keys (`shared_pkcs11`) |
| Slots seen by a client | fixed when the client initialises the module (`filter.c`: `filter_C_Initialize` → `filter_reinit`). The free slot SoftHSM2 adds after a `C_InitToken` is not seen until the client connects again, so one process cannot initialise several tokens in a row; `provision_pkcs11` (three tokens in one process) fails for that and is left out. Provisioning one token once, as the service `provision` does, works |
| The HSM restarted under running sidecars | they do not recover: every call fails with `CKR_DEVICE_ERROR`, since `p11-kit-client.so` connects to the server in `C_Initialize` only and a new session goes nowhere. Health turns NOT_SERVING after its interval, liveness stays green, so a pod is never restarted. Restarting the sidecar recovers it; the keys are kept in the tokens volume. To be fixed in the sidecar for every module that does not reconnect by itself: TASK-480 |
| Cost per call | the same SoftHSM2 build, 2,000 calls after 200 to warm up: ECDSA P-256 sign 36 µs in process, 54 to 104 µs through the socket; AES-GCM decrypt 9 µs against 28 to 38 µs; `C_GetSessionInfo` 0.16 µs against 4 to 5 µs. About 4 to 5 µs a round trip, more under load, small against a network HSM's milliseconds |

## Stage 2: sidecars on several hosts

Not built. If a shared test environment needs one test HSM for sidecars on several nodes, the
socket needs a leg across the network, test-only, in front of a protocol that authenticates
nobody:

- mTLS on both ends (servers.md rule 29), a forwarder in the HSM's pod and one in each sidecar's
  pod, the allowlist naming the sidecars' identities;
- a tool beside the code (`socat` or `stunnel`, GPL-2, not linked) or a small forwarder of ours
  on rustls, which would hold to the TLS profile the sidecar uses;
- TASK-480 first, since a dropped leg is a lost connection the sidecar must survive.

Recommendation: keep one test HSM per compose project, pod or node, which p11-kit is made for,
and build stage 2 only when a test environment needs it; production uses the vendor's network
HSM, which brings its own authentication, TLS and high availability.
