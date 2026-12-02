---
id: TASK-319
title: 'Go: mutation testing for the units that hold a security decision'
status: To Do
assignee: []
created_date: '2026-11-14T20:52:00Z'
updated_date: '2026-12-02 20:51'
labels:
  - go
  - release
  - parked
dependencies: []
ordinal: 334000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
docs/design/testing.md asks a unit that holds a security decision for a mutation threshold; the Rust workspace has one (TASK-53, TASK-281), the Go modules have none (go/Justfile has no mutation recipe). oidf, openid, dpop, nonce, pep are such units. Found while planning TASK-315.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A just recipe runs mutation testing on the Go units with a threshold and gates their release
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Postponed (maintainer, 2026-11-17): the maintainer builds CI runner Docker images per language (Rust, Go, …) separately; the Go mutation tool comes with them.

2026-11-22, maintainer: later, for all Go units at once.

2026-12-02: archived in the backlog cleanup; no plan or owner yet. Reopen when Go mutation testing is taken up.
<!-- SECTION:NOTES:END -->
