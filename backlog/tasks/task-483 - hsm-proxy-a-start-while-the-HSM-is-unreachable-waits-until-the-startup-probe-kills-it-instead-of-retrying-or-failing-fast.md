---
id: TASK-483
title: >-
  hsm-proxy: a start while the HSM is unreachable waits until the startup probe
  kills it, instead of retrying or failing fast
status: Done
assignee: []
created_date: '2026-12-03 15:16'
updated_date: '2026-12-03 21:47'
labels:
  - rust
  - security
  - keys
dependencies:
  - TASK-480
references:
  - rust/ti-hsm-proxy/src/main.rs
priority: medium
ordinal: 482000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found 2026-12-03 in the kind cluster (TASK-482): with the HSM not yet reachable, each sidecar's hsm-proxy hung at start until the startup probe (30 x 2 s) killed it with exit 137; the next start, with the HSM up, succeeded. Likely p11-kit-client.so's C_Initialize or C_OpenSession waiting on the forwarder's TCP connect to a Service without endpoints; not yet traced. Since TASK-480 the running sidecar recovers from a lost HSM; at start it has no pool yet and nothing retries. Wanted: a start that keeps trying to open the pool with a bounded wait per try, health served meanwhile (NOT_SERVING, liveness green), or that fails fast with a message naming the HSM, rather than an unexplained kill.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 With the HSM unreachable at start, hsm-proxy says so in its log within seconds and either serves NOT_SERVING until the HSM answers or exits with a message naming it; no kill by the startup probe in the kind setup
- [x] #2 Traced and recorded which call blocked (module initialisation, session, login) and for how long
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-03, started and paused: in the kind cluster (since deleted) hsm-proxy started with the HSM scaled to zero printed nothing for about 60 s until the startup probe killed it (exit 137), while the forwarder's TCP connect was refused at once (kube-proxy: REJECT, no endpoints): the wait is in the process, not on the network. In Docker the same refused leg made hsm-proxy exit within seconds with 'initialise the module: CKR_DEVICE_ERROR'. Not yet traced which call blocks in the pod: gdb could not be installed in the kind node (no network), /proc of the target not read yet. Next: reproduce outside kind with a leg that drops packets instead of refusing, or read /proc/<pid>/task/*/syscall from a debug container.

2026-12-03, resumed.

Traced 2026-12-03:
- Docker, forwarder chain to a far end that accepts and stays silent: hsm-proxy one thread, syscall 63 (read, arm64), wchan unix_stream_read_generic, its one fd the socket to /run/p11/hsm.sock; nothing logged, still running after 132 s. The first call that crosses the connection is C_Initialize (with a refused leg the error is 'initialise the module: DeviceError'), so p11-kit-client.so waits in C_Initialize for the RPC handshake, without a bound. Refused, unresolvable and missing legs fail within a second (missing socket: 'no token labelled', now worded as the HSM not reachable).
- kind (kindnet, kube-proxy iptables): a Service without endpoints does not refuse here, the leg waits, as above. A client starting while the HSM pod starts also hung after C_Initialize, both ends in read(), queues empty: TASK-491.
- Fix: the start runs in a thread bounded by HSM_PROXY_START_TIMEOUT_MS (default 10 s; module, token, sessions, login), logs 'opening the token' first, and exits 1 with the module and token named; a blocked module call cannot be cancelled nor the module initialised beside it, so no in-process retry. hsm-provision bounds its token work to 30 s. Exit with a thread blocked in the module does not hang (shown).
- Shown in kind, HSM scaled to zero: hsm-proxy exits after 10 s with the message (exit 1, restarts with back-off), no startup-probe kill; provisioning gives up after 30 s; both recover once the HSM is back (69 s in all). just hsm-proxy-test-hsm and tcp green; check-changed green.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
hsm-proxy's start is bounded: it logs 'opening the token', gives the module HSM_PROXY_START_TIMEOUT_MS (default 10 s) to initialise, find the token and open its sessions, and otherwise exits 1 naming module and token, so the platform restarts it instead of the startup probe killing a silent process. Traced: p11-kit-client.so waits without bound in C_Initialize's RPC read while the far end accepts and does not answer. hsm-provision bounds its token work to 30 s. Shown in kind with the HSM away and coming back. Follow-up: TASK-491 (a connection made while the HSM starts deadlocks the forwarder chain; module calls of a running sidecar are not bounded).
<!-- SECTION:FINAL_SUMMARY:END -->
