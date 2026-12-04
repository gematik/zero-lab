---
id: TASK-492
title: 'hsm-proxy: what a running sidecar does when a module call never returns'
status: To Do
assignee: []
created_date: '2026-12-04 07:01'
labels:
  - hsm-proxy
dependencies: []
priority: medium
ordinal: 491000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Split from TASK-491. A PKCS#11 call of a running sidecar that blocks in the module (p11-kit-client.so or a vendor's module waiting on its HSM without a bound) holds its session for good; health reports NOT_SERVING once the background check times out, but liveness stays green, so nothing restarts the sidecar. A blocked call cannot be cancelled and the module cannot be initialised again beside it. TASK-491 removed the cause seen in the test HSM (socat's lost request); the question stays for vendors' modules.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Decided and recorded what a running sidecar does when a module call never returns (e.g. liveness fails after the check has timed out repeatedly, so the platform restarts it)
<!-- AC:END -->
