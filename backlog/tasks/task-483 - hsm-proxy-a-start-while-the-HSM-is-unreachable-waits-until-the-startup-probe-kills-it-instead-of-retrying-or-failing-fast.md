---
id: TASK-483
title: >-
  hsm-proxy: a start while the HSM is unreachable waits until the startup probe
  kills it, instead of retrying or failing fast
status: To Do
assignee: []
created_date: '2026-12-03 15:16'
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
- [ ] #1 With the HSM unreachable at start, hsm-proxy says so in its log within seconds and either serves NOT_SERVING until the HSM answers or exits with a message naming it; no kill by the startup probe in the kind setup
- [ ] #2 Traced and recorded which call blocked (module initialisation, session, login) and for how long
<!-- AC:END -->
