---
id: TASK-514
title: 'ti-hsm-sidecar: follow a key rotation without a restart'
status: To Do
assignee: []
created_date: '2026-12-06 09:32'
labels:
  - hsm
dependencies:
  - TASK-511
priority: low
ordinal: 512000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found in TASK-513: the sidecar reads its keys file only at start, so a rotation on the central test HSM (or a network HSM) reaches a running sidecar only through a restart. For the admin lifecycle against one HSM, a sidecar takes a changed keys file while serving: finds and checks the new keys, keeps serving the old ones until they leave the file.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A changed keys file is taken while serving; a key that fails its checks leaves the old set in force and is logged
- [ ] #2 Calls in flight are not refused during the change; a test proves it
<!-- AC:END -->
