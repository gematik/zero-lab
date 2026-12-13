---
id: TASK-534
title: 'Go: release kv/postgres v0.16.0 and pep/proxy v0.8.0'
status: In Progress
assignee: []
created_date: '2026-12-13T13:55:00Z'
labels:
  - go
  - kv
  - release
dependencies:
  - TASK-530
  - TASK-531
references:
  - docs/conventions/git-and-releases.md
priority: medium
ordinal: 532000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
TASK-530 and TASK-531 change what a deployment needs to start: zero-pep-proxy and zero-pdp use WithNoSyncStandbyAccepted, which no released kv/postgres has, so neither builds outside the workspace until they require the new tag. go/pdp is frozen and is not released, but requires the new tag.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 just kv-postgres-test and just kv-e2e-test pass on the released code
- [ ] #2 go/kv/postgres/v0.16.0 and go/pep/proxy/v0.8.0 are pushed, the release notes name what stops a start
- [ ] #3 zero-pep-proxy installs from its tag, and pep/proxy and pdp build outside the workspace
<!-- AC:END -->
