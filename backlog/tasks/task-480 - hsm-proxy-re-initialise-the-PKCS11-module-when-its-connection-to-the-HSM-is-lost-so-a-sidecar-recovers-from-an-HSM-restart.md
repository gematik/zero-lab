---
id: TASK-480
title: >-
  hsm-proxy: re-initialise the PKCS#11 module when its connection to the HSM is
  lost, so a sidecar recovers from an HSM restart
status: To Do
assignee: []
created_date: '2026-12-03 14:25'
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
- [ ] #1 After the HSM restarts (p11-kit server; Utimaco's simulator), a running sidecar serves again within a few health intervals without being restarted; a gated test proves it
- [ ] #2 Re-initialisation happens only on the codes that mean the module lost the HSM (CKR_DEVICE_ERROR, CKR_DEVICE_REMOVED, CKR_CRYPTOKI_NOT_INITIALIZED and the like, listed in one place), is bounded in how often it is tried, and does not disturb calls that do not need it
- [ ] #3 Health reports NOT_SERVING while the HSM is away and SERVING once the module is back; the log line of TASK-405 names the re-initialisation
<!-- AC:END -->
