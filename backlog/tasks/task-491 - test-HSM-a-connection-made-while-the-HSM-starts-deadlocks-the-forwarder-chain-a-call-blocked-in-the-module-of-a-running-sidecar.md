---
id: TASK-491
title: >-
  test HSM: a connection made while the HSM starts deadlocks the forwarder
  chain; a call blocked in the module of a running sidecar
status: To Do
assignee: []
created_date: '2026-12-03 21:47'
labels:
  - hsm-proxy
  - test-hsm
dependencies: []
priority: medium
ordinal: 490000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found 2026-12-03 in kind while working TASK-483. A client (hsm-provision, hsm-proxy) whose pod starts while the HSM pod starts gets a TCP connection through forwarder connect -> Service -> forwarder serve -> p11-kit server, and then waits forever: the client in read() on the forwarder's Unix socket (in C_Initialize or a later call), the p11-kit-remote worker for that connection also in read(), every TCP queue empty at both ends. A request was consumed in the socat chain and not forwarded. Seen with socat 1.7.4.4 (bookworm) and 1.8.0.3 (trixie). Not seen when the client starts after the HSM is up, nor in Docker compose, where the legs connect at once. The HSM pod also keeps many CLOSE_WAIT connections from its tcpSocket readiness probe with 1 byte unsent. TASK-483 bounds the start of hsm-proxy and hsm-provision, so they restart and recover; not bounded: a call of a running sidecar that blocks this way holds its session, health reports NOT_SERVING once the check times out, and liveness stays green, so nothing restarts it. Next: reproduce in compose with a delayed TCP leg (netem), find the socat behaviour (or replace socat in the forwarder), and decide whether hsm-proxy needs a bound on module calls at run time (a stuck call cannot be cancelled: liveness from a check that times out repeatedly?).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The cause of the lost request is traced and recorded
- [ ] #2 A connection made while the HSM starts answers once the HSM is up, or fails so the client retries; shown in kind
- [ ] #3 Decided and recorded what a running sidecar does when a module call never returns
<!-- AC:END -->
