---
id: TASK-426
title: >-
  hsm-proxy: health goes stale when the token hangs, stays SERVING while ending,
  and rule 31's cases are untested
status: Done
assignee: []
created_date: '2026-11-25T18:02:00Z'
updated_date: '2026-12-03 18:36'
labels:
  - rust
  - security
dependencies: []
priority: medium
ordinal: 439000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found on 2026-11-25 by reading ti-hsm-proxy's health against servers.md rule 31, the agreed health design of the observability draft (backlog DRAFT-1, 2026-11-22) and zeta-authserver-go's implementation of it (internal/host/health.go). From the code, not reproduced.

What matches: startup and readiness ask grpc.health.v1 for SERVING and liveness only that the socket answers; a background check every HSM_PROXY_HEALTH_INTERVAL_MS keeps the state and probes read it; every session busy counts as serving; the first check runs before the listener serves; exec probes of the binary without a shell; beside a TCP listener the health is on a Unix socket, not a port; over mTLS grpc.health.v1 answers without a client certificate.

What differs:
1. The background check has no bound and the state no age. check() runs HsmProxy::health in spawn_blocking; the wait bounds getting a session, not the PKCS#11 call. A module that hangs stalls the watcher, and grpc.health.v1 keeps the last status, SERVING, for good. zeta-authserver-go bounds a round (3 s) and is not ready when nobody has checked for three intervals.
2. Ending: on SIGTERM the server shuts down gracefully but never reports NOT_SERVING first, so the pod stays in the Service until the listener is gone. The design: not ready at once, live until the end (authserver: Health.End).
3. HsmProxyService.HealthCheck asks the token on every call and takes a session for it, instead of reading the kept state (rule 31: a probe makes no call to a dependency). It also returns version and hsm_info to whoever reaches a Unix or accepted-plaintext listener; the fields are the interface's (A_28829), so this stays and is recorded as such.
4. Rule 31's tests are missing: with the token stopped the sidecar turns not ready and stays alive; with every session busy it stays ready; a probe answers within its timeout while the token hangs. Only the serving case is tested (task_389_the_sidecars_health_is_probed_over_its_socket).
5. The images declare no HEALTHCHECK, though hsm-proxy health ready exists for it (draft: one command for Kubernetes, Docker and compose; the authserver's image declares it).
Already a task: a log line and metrics on every change of health (TASK-405).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A check round is bounded, and a state older than three intervals reports NOT_SERVING; a test with a hanging token shows the probe answering within its timeout and turning not ready
- [x] #2 On SIGTERM grpc.health.v1 reports NOT_SERVING before the listener closes, and health live keeps passing until the process ends
- [x] #3 HealthCheck of the interface answers from the kept state without taking a session
- [x] #4 Tests named after rule 31: token stopped, not ready and alive; every session busy, ready
- [x] #5 Dockerfile and Dockerfile.simulator declare HEALTHCHECK with hsm-proxy health ready
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Branch feat/hsm-proxy-health, with TASK-480 and TASK-405.
1. A health state in the core (src/health.rs, no clock of its own: the caller passes the instant): the outcome of the last check with its reason and time, and whether the sidecar is ending. Serving only when checked, the last check answered, it is younger than three intervals and the sidecar is not ending (as zeta-authserver-go's Health.Ready).
2. The gRPC transport serves grpc.health.v1 itself from that state (tonic-health's generated server trait, no new feature): Check reads it, Watch sends each change and ends when the sidecar ends. The reporter of tonic-health goes.
3. The watcher bounds each round (the interval, at most 3 s, as the authserver's healthTimeout); a check still running at the next tick is not started again but counted as no answer.
4. On SIGTERM the state turns ending (NOT_SERVING) before the graceful shutdown closes the listener.
5. HsmProxyService.HealthCheck reads the same state and takes no session.
6. Tests named after rule 31 on the memory backend through the gRPC transport: store away, not ready and alive; every session busy, ready; a hanging store, the probe answers within its timeout and turns not ready; ending.
7. HEALTHCHECK in Dockerfile and Dockerfile.simulator.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-03 on feat/hsm-proxy-health. src/health.rs: HealthState (no clock of its own) keeps the last check's outcome and time and whether the sidecar ends; serving only when checked, the last check answered, younger than three intervals, not ending. transport/grpc.rs serves grpc.health.v1 itself from it (tonic-health's generated server trait; the reporter is gone, no new feature): Check, and Watch as a stream that sends the status, then each change (looked at every min(interval, 1 s)), and ends once the sidecar ends. The maintainer asked whether grpc.health.v1 is needed at all (2026-12-03); weighed against the CLI alone and the interface's HealthCheck: kept, so that a kubelet's native grpc probe on a plaintext listener works as ZETA's chart probes hsm_sim. The background check: each round bounded to min(interval, 3 s), as zeta-authserver-go's healthTimeout; a check still running at the next tick is awaited again, not started on top of it. On shutdown the state ends (NOT_SERVING) before tonic's graceful shutdown closes the listener; without that a Watch of tonic-health's reporter would have stayed open and held the graceful shutdown. HsmProxyService.HealthCheck reads the same state (no session, no spawn_blocking). Tests on the memory backend through the transport (gates that hang check or signing): store away not ready and alive, busy ready, a hanging store answered within the probe's timeout and turning not ready, HealthCheck while the store hangs, a Watch told NOT_SERVING and ended, and beside a plaintext TCP listener, with a call in flight draining, the health socket alive and NOT_SERVING. 40 runs green after a test-only race (the aborted watcher still held the callback). HEALTHCHECK in both Dockerfiles. Ending does not wait: in Unix mode the socket stops accepting with the graceful shutdown, as zeta-authserver-go's Shutdown does; a native sidecar is ended after its workload anyway.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Health is a kept state (src/health.rs) that every probe reads: the background check is bounded (the interval, at most 3 s) and not started twice while the token hangs; a state older than three intervals is NOT_SERVING; grpc.health.v1 (Check and Watch) is served from it in place of tonic-health's reporter, whose Watch would have held a graceful shutdown; on SIGTERM the sidecar is NOT_SERVING before the listener closes and every Watch ends; the interface's HealthCheck reads the same state without a session; both Dockerfiles declare HEALTHCHECK. grpc.health.v1 kept after the maintainer weighed dropping it, for a kubelet's native gRPC probe. Verified: rule 31's cases through the transport on the memory backend (store away, busy, hanging, ending, draining beside TCP; 40 runs green), the SoftHSM2 suites, just hsm-proxy-test-hsm unix and tcp with the HSM restart of TASK-480, full just check in rust/.
<!-- SECTION:FINAL_SUMMARY:END -->
