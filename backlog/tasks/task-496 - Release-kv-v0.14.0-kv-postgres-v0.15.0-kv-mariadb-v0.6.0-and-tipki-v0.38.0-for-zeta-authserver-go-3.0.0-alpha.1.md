---
id: TASK-496
title: >-
  Release kv v0.14.0, kv/postgres v0.15.0, kv/mariadb v0.6.0 and tipki v0.38.0
  for zeta-authserver-go 3.0.0-alpha.1
status: To Do
assignee: []
created_date: '2026-12-04 17:12'
labels:
  - release
dependencies: []
ordinal: 495000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Asked by zeta-authserver-go (its TASK-264, maintainer 2026-12-04), which pins tags only. Untagged on main: kv/postgres one key index with the primary key in collation C (TASK-485), prefix reads bounded by an explicit upper key (TASK-486), kv/mariadb locking reads as text so that Galera loses no update (TASK-487), kv.Extend through any wrapper (TASK-451), the secret file mode check of kv.LoadKeyring (TASK-446); tipki's OCSP time window by rule (TASK-460) and A_23225 as the default for nonQES (TASK-495, in progress). Release as go/docs/development.md says: the gated suites kv-postgres-test, kv-mariadb-test and kv-e2e-test, just audit, the rows of AGENTS.md, a section per module in ReleaseNotes.md, just sync, just tag, just push-tags. tipki after TASK-495 is merged.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 go/kv/v0.14.0, go/kv/postgres/v0.15.0 and go/kv/mariadb/v0.6.0 are tagged and pushed, with their gated suites recorded in ReleaseNotes.md
- [ ] #2 go/tipki/v0.38.0 is tagged and pushed after TASK-495
- [ ] #3 zeta-authserver-go is told the tags
<!-- AC:END -->
