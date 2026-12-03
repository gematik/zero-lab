---
id: TASK-480
title: >-
  hsm-proxy: re-initialise the PKCS#11 module when its connection to the HSM is
  lost, so a sidecar recovers from an HSM restart
status: Done
assignee: []
created_date: '2026-12-03 14:25'
updated_date: '2026-12-03 16:07'
labels:
  - rust
  - security
  - keys
dependencies:
  - TASK-478
references:
  - rust/ti-hsm-proxy/src/pool.rs
priority: high
ordinal: 480000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found 2026-12-03 (TASK-478): with the test HSM (SoftHSM2 behind p11-kit server) restarted under two running sidecars, every call fails for good with CKR_DEVICE_ERROR ('find the key …: PKCS#11 DeviceError'): the pool replaces the session, but p11-kit-client.so connects to the server in C_Initialize only, so a new session goes nowhere. Health turns NOT_SERVING after the interval (as it should), liveness stays green, so under Kubernetes the pod is never restarted and never recovers; restarting the sidecar recovers it, the keys being kept by the HSM. A module whose connection to a network HSM drops and that does not reconnect by itself behaves the same; Utimaco's library under a simulator restart is untested (TASK-389 notes). cryptoki 0.12.1 allows it: Pkcs11::finalize consumes one clone and initialize may be called again; open questions are sessions in flight on other threads during C_Finalize, the slot found again by the token's label, and how often to try while the HSM is away.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 After the HSM restarts (p11-kit server; Utimaco's simulator), a running sidecar serves again within a few health intervals without being restarted; a gated test proves it
- [x] #2 Re-initialisation happens only on the codes that mean the module lost the HSM (CKR_DEVICE_ERROR, CKR_DEVICE_REMOVED, CKR_CRYPTOKI_NOT_INITIALIZED and the like, listed in one place), is bounded in how often it is tried, and does not disturb calls that do not need it
- [x] #3 Health reports NOT_SERVING while the HSM is away and SERVING once the module is back; the log line of TASK-405 names the re-initialisation
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. Error::module_lost: the codes that mean the module lost the HSM (CKR_DEVICE_ERROR, CKR_DEVICE_REMOVED, CKR_CRYPTOKI_NOT_INITIALIZED, CKR_TOKEN_NOT_PRESENT), in one place. 2. Pool keeps the module and the token's label; a call whose session is lost and cannot be reopened for such a code makes the pool initialise the module again: under a write lock that waits for calls in flight, the old sessions forgotten (after C_Finalize they are gone, and closing them later could close a new session of the same handle), C_Finalize, C_Initialize, the slot found again by label, the sessions opened again; at most once a second; while it fails the pool answers at once that the HSM is away, not Busy, so health is NOT_SERVING. 3. The backend's retry then finds its keys again. 4. Gated proof: just hsm-proxy-test-hsm restarts the HSM under the running sidecars and the shared test passes without restarting them, over unix and tcp; then the kind cluster. 5. Utimaco: restart the simulator under hsm-proxy.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-03 on fix/hsm-proxy-module-reinit. Error::module_lost (CKR_DEVICE_ERROR, CKR_DEVICE_REMOVED, CKR_TOKEN_NOT_PRESENT, CKR_CRYPTOKI_NOT_INITIALIZED; session_lost now includes the last). Pool keeps the module's context and the token's label; a call whose session is lost and cannot be reopened for such a code initialises the module again: a RwLock lets calls in flight finish first (C_Finalize must not meet one), the old sessions are forgotten (closing them after C_Finalize could close a new session of the same handle), C_Finalize, C_Initialize, slot found again by label, sessions opened again; at most once a second; while it fails the pool answers at once with CKR_DEVICE_ERROR (not Busy, so health is NOT_SERVING). Found on the way and fixed: after the module is initialised again, object handles are numbered anew and a cached handle named another key (sign answered CKR_KEY_FUNCTION_NOT_PERMITTED; with two signing keys it could have signed with the wrong one): each session carries the module's generation, the backend keeps a handle with the generation it was found in and finds the key again by label when they differ. Proof: just hsm-proxy-test-hsm (unix and tcp) restarts the HSM under the two sidecars, checks both log 'the module lost the HSM and is initialised again', that neither was restarted (StartedAt), and that shared_pkcs11 passes again; all suites green. kind cluster (TASK-482): test-hsm-0 deleted, both sidecar pods stay ready with 0 restarts and log the line. Unit test task_480_a_lost_hsm_is_told_apart_from_a_lost_session_and_a_refusal. SoftHSM2 in process: 27 green. Found: a start while the HSM is unreachable hangs until the startup probe kills it (TASK-483).

2026-12-03, Utimaco (SDK 4.40 simulator, just hsm-proxy-utimaco): the simulator killed (SIGKILL; it ignores SIGTERM) and started again under the running hsm-proxy: its library does not reconnect by itself (CKR_DEVICE_ERROR, also in new processes, until initialised again); hsm-proxy logged 'not back yet' once, then 'initialised again', health ready again in the same process; all five suites green afterwards (27/27). The simulator itself aborts with 'Address already in use' while the connections of before are in TIME_WAIT (53 s here): it binds 3001 without SO_REUSEADDR; the harness waits. The 'not back yet' line is now logged once per loss, not once a second. docs/utimaco.md has the section.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
hsm-proxy recovers from an HSM that restarts or a link that drops: when no session can be opened because the module lost its HSM (Error::module_lost), the pool waits for calls in flight, finalises and initialises the module again, finds the token by label and reopens its sessions, at most once a second, without the sidecar being restarted; meanwhile health is NOT_SERVING and one log line says so. A cached key handle is used only with sessions of the module generation it was found in, since object handles are numbered anew and an old one named another key. Proven with the test HSM (unix and tcp, in the recipe), in a kind cluster (HSM pod deleted, sidecar pods stay ready with no restart) and with Utimaco's simulator killed and started again. Follow-up: TASK-483 (a start while the HSM is unreachable).
<!-- SECTION:FINAL_SUMMARY:END -->
