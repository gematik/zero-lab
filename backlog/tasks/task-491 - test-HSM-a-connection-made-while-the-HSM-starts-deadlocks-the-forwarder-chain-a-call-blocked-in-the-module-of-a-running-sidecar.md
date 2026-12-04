---
id: TASK-491
title: 'test HSM: a connection made while the HSM starts deadlocks the forwarder chain'
status: Done
assignee: []
created_date: '2026-12-03 21:47'
updated_date: '2026-12-04 07:01'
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
- [x] #1 The cause of the lost request is traced and recorded
- [x] #2 A connection made while the HSM starts answers once the HSM is up, or fails so the client retries; shown in kind
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Traced 2026-12-04 in kind (fresh deploy, everything at once; the first provisioning attempt sticks in most runs), socat 1.8.0.3 under strace on both forwarders:
- The provisioning pod's connect side accepts hsm-provision's connection and connects TCP to the Service while it has no ready endpoint: connect() returns after 5 s of SYN retransmits (ss: retrans 0/5).
- Straight after, pselect6 reports the TCP socket readable before a byte has arrived; socat, whose descriptors are blocking, calls read() on it and waits there until the HSM's version byte comes 4 ms later.
- The next pselect6 again reports the TCP socket readable without data; socat blocks in read(TCP) and never reads the client's next request (34 bytes, Recv-Q of the Unix socket), which the p11-kit-remote worker waits for: the deadlock. Live: socat child syscall read(fd 5 = TCP), wchan wait_woken; hsm-provision's worker thread in read() on the Unix socket.
- Connections that come up at once (the sidecars, later attempts) never show the false readiness. Which kernel condition makes the socket poll readable after the retransmitted SYNs is not established (no error queue is set by socat, read does not return an error); the fault in the forwarder is that one blocking read in a select loop stops both directions.
- The LAST_ACK sockets of the HSM pod with 1 byte in the send queue are the kubelet's tcpSocket probes: the 1 is the FIN still unacknowledged, harmless orphans that time out; not CLOSE_WAIT as first written.

Fix 2026-12-04: hsm-forward (src/bin/hsm-forward.rs, feature simulator, std only) replaces socat and forwarder.sh: a thread per direction, a 5 s bound on the TCP connect, a log line for each leg that does not connect; in the connector image, the forwarder image is gone. Shown: just hsm-proxy-test-hsm tcp passes (shared 1/1 twice, token 15/15, grpc 8/8, recovery 1/1, tcp 2/2); kind, 7 fresh deploys of everything at once: provisioning completes every time, the first attempt gets connection refused while the HSM pod starts, exits at once and the Job's retry succeeds; sidecars available every time; no connection stuck. AC #3 (a running sidecar's call that never returns) moved to its own task.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
The lost request was socat's: after a connect that took several SYNs the TCP socket polled readable without data, socat's blocking read on it held up the other direction, and the client's next request stayed unread. hsm-forward, a std-only binary of the crate in the connector image, copies each direction in a thread of its own and bounds the TCP connect to 5 s; the socat forwarder image is removed. Shown with the TCP suites and repeated fresh deploys in kind.
<!-- SECTION:FINAL_SUMMARY:END -->
