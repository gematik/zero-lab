# A central test HSM, the one way to simulate

One HSM for development and test operation, and `ti-hsm-pkcs11-sidecar` sidecars that only connect to it,
as they connect to a vendor's network HSM in production: the keys are provisioned once, every
sidecar finds them, none makes any (TASK-478). Never production. It is the one way to simulate
an HSM for the sidecar (TASK-513): with one token per pod, like keys would need a seed or an
import, and a rotation or a restart would be one pod's, so the administration of an HSM could not
be practised. `just hsm-sidecar-simulator` remains for a developer's local run.

```
hsm (one container)                          provision (once)          sidecar-a, sidecar-b, …
  SoftHSM2 2.7.0                               hsm-provision             ti-hsm-pkcs11-sidecar, production image
  └─ p11-kit server 0.26.6, ONE process        └─ p11-kit-client.so      └─ p11-kit-client.so (by SHA-256)
       unix:/run/p11-kit/hsm.sock  ◄──────────────── volume p11 ─────────────────┘
  tokens in a volume (they outlive a restart)  PIN → volume pin ──────► read-only
                                               module → volume module ► read-only
```

- **One process holds the token.** `p11-kit server` loads SoftHSM2 once and serves it on a Unix
  socket; every client loads `p11-kit-client.so`, which forwards each PKCS#11 call there
  (`P11_KIT_SERVER_ADDRESS`). So all sidecars see the same keys, and SoftHSM2's file store has
  one writer.
- **The sidecar is unchanged:** its production image, with `p11-kit-client.so` mounted read-only
  and named by path and SHA-256, as an operator mounts a vendor's module
  ([operating](../docs/operating.md)). The module needs only the C library.
- **No network:** every container runs with `network_mode: none`; the socket is the only way to
  the HSM.
- **Everything may be redistributed** (SoftHSM2 BSD-2-Clause, p11-kit BSD-3-Clause), so this
  can run in a shared test environment and in public CI, unlike a vendor's simulator.
- One image of its own, `ti-hsm-demo`, distroless on the production image's base. It is the HSM
  by default, and has `hsm-provision` and `hsm-forward` in `/usr/local/bin`, each started as the
  entrypoint, and `/opt/hsm/p11-kit-client.so` (TASK-550).
- **The module's SHA-256 differs by platform.** It is beside the module,
  `/opt/hsm/p11-kit-client.so.sha256`, and in the release notes for a published image; of one in a
  registry `just hsm-sidecar-demo-module-sha256 <image>` prints both platforms'.

## Running

```console
just hsm-sidecar-test-hsm      # build, start, provision once, two sidecars; check and tear down
```

The recipe starts the compose project, checks that what one sidecar signs or encrypts the other
verifies or decrypts (`tests/shared_pkcs11.rs`), runs the suites against a token through
`p11-kit-client.so`, and removes containers and volumes. To keep it running, from `rust/`:

```console
P11_KIT_CLIENT_SHA256=<sha256 of /opt/hsm/p11-kit-client.so in ti-hsm-demo:local> \
  docker compose -f ti-hsm-sidecar/test-hsm/compose.yaml up -d --wait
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
| The HSM restarted under running sidecars | at first they did not recover: every call failed with `CKR_DEVICE_ERROR`, since `p11-kit-client.so` connects to the server in `C_Initialize` only. Since TASK-480 the sidecar initialises the module again and serves again without being restarted; the recipe restarts the HSM and proves it over both transports, and on Kubernetes the sidecar pods stay ready with no restart after the HSM's pod is deleted. On the way: object handles are numbered anew after that, so a cached handle may name another key; each handle is tied to the generation of the module it was found in and found again by label otherwise |
| Cost per call | the same SoftHSM2 build, 2,000 calls after 200 to warm up: ECDSA P-256 sign 36 µs in process, 54 to 104 µs through the socket; AES-GCM decrypt 9 µs against 28 to 38 µs; `C_GetSessionInfo` 0.16 µs against 4 to 5 µs. About 4 to 5 µs a round trip, more under load, small against a network HSM's milliseconds |

## Across pods and nodes (TASK-482)

p11-kit has no TCP transport, so a forwarder carries the socket across the network:
`hsm-forward serve` beside the HSM (TCP 5541 to its Unix socket) and `hsm-forward connect` in each
client's pod (a Unix socket for `p11-kit-client.so` to the HSM's address). `hsm-forward` is a
binary of this crate in the image `ti-hsm-demo`, built with the feature `simulator` only, and uses
the standard library alone. `ti-hsm-pkcs11-sidecar` is unchanged.

Each direction of a connection has a thread of its own, so a read waiting on one side never holds
up the other. socat, the forwarder before it, copied both directions in one loop and lost
requests: after a connect that took several SYNs, because the Service had no ready endpoint yet,
the TCP socket polled readable without data, and socat's blocking read on it kept the client's
next request unread while the HSM waited for it (TASK-491). A TCP leg that does not connect
within 5 s closes the client's connection, so `p11-kit-client.so` fails and `ti-hsm-pkcs11-sidecar` or
`hsm-provision` exits and is started again, instead of waiting.

```
pod test-hsm                                pod of a workload (any node)
  hsm: p11-kit server ── /run/p11-kit ── forwarder serve :5541 ◄──── plaintext ──── forwarder connect ── /run/p11-kit ── ti-hsm-pkcs11-sidecar ── /run/ti-hsm-pkcs11-sidecar ── workload
```

The leg is **plaintext the operator accepts** (servers.md rule 29): `hsm-forward` does not start
without `TEST_HSM_PLAINTEXT_ACCEPTED=true`, and says so in its log. What protects it is the
deployment's:

- a NetworkPolicy that lets only pods labelled `hsm-proxy.gematik.de/test-hsm-client: "true"`
  reach the HSM's port, and nothing else reach its pod ([networkpolicy.yaml](kubernetes/networkpolicy.yaml));
- the cluster's encryption between nodes (GKE Dataplane V2's), or a mesh.

p11-kit authenticates nobody: every pod with the label uses the token. Test keys only. Own TLS
or mTLS on the leg would be needed to tell callers apart, or once a deployment runs
confidential, when rule 29's allowance for accepted plaintext ends.

`hsm-forward` sets `TCP_NODELAY` on both TCP ends: every PKCS#11 call is a small request and answer,
and without it Nagle's algorithm with delayed acknowledgements made the token suite take 8.3 s
instead of 0.2 s.

### Locally

```console
just hsm-sidecar-test-hsm tcp
```

[compose.tcp.yaml](compose.tcp.yaml) puts the HSM, the provisioning and two sidecars into network
namespaces of their own, joined only by forwarders on an internal network, as pods on different
nodes; the recipe proves the two sidecars serve the same keys and runs the suites over the leg.
Result on 2026-12-03: shared 1/1, token 15/15, grpc 8/8, recovery 1/1, tcp 2/2.

### On GKE, in a test namespace

1. Use the published images, or build the two and push them to the test project's registry (they
   hold nothing proprietary and may be pushed):

   ```console
   docker build -f ti-hsm-sidecar/test-hsm/Dockerfile -t "$REGISTRY/ti-hsm-demo:$TAG" .
   docker build -f ti-hsm-sidecar/Dockerfile -t "$REGISTRY/ti-hsm-pkcs11-sidecar:$TAG" .
   ```

2. In [kubernetes/kustomization.yaml](kubernetes/kustomization.yaml): the namespace, `REGISTRY` and
   `TAG`, and the SHA-256 of `/opt/hsm/p11-kit-client.so` for the nodes' platform.
3. `kubectl --context <test cluster> apply -k ti-hsm-sidecar/test-hsm/kubernetes`

What it makes: the HSM as a StatefulSet of one, its tokens on a volume, with a Service; the
provisioning as a Job, its forwarder a native sidecar (Kubernetes 1.29) so the Job ends when
`hsm-provision` does; `hsm-sidecar-example`, two replicas of a pod with `ti-hsm-pkcs11-sidecar` in its
production image, the module mounted from `ti-hsm-demo` as an image volume, and its forwarder, to which a workload is added as a container mounting the volume `hsm`; the
NetworkPolicies; the PIN as a Secret and the keys as a ConfigMap. Everything runs as 65532, with
a read-only root and no capabilities. The manifests validate (`kubeconform -strict`, Kubernetes
1.33) and run in kind (TASK-483, TASK-491); the module's image volume needs a cluster that mounts
image volumes, as kind's Kubernetes 1.37 does, where the sidecars stayed ready without a restart
of their own when the HSM's pod was deleted (TASK-513). Until the provisioning Job has made the
token, a sidecar stops and is restarted.

Production is different: a vendor's network HSM brings its own authentication, TLS and high
availability, and the sidecar loads the vendor's module ([operating](../docs/operating.md)).
