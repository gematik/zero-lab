---
id: TASK-534
title: 'Go: release kv/postgres v0.16.0 and pep/proxy v0.8.0'
status: Done
assignee: []
created_date: '2026-12-13T13:55:00Z'
updated_date: '2026-12-13T14:03:00Z'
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
- [x] #1 just kv-postgres-test and just kv-e2e-test pass on the released code
- [x] #2 go/kv/postgres/v0.16.0 and go/pep/proxy/v0.8.0 are pushed, the release notes name what stops a start
- [x] #3 zero-pep-proxy installs from its tag, and pep/proxy and pdp build outside the workspace
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
go/kv/postgres v0.16.0 and go/pep/proxy v0.8.0 tagged and pushed. just kv-postgres-test and just kv-e2e-test passed; just check passed but for go-jose v3 in zaddy (TASK-522). The proxy and go/pdp pin the new tag and pass their tests outside the workspace; zero-pep-proxy installs from its tag. Not done: the image of zero-pep-proxy is not published; the proxy's revocation test against Postgres is still broken (TASK-532).
<!-- SECTION:FINAL_SUMMARY:END -->
