---
id: TASK-532
title: >-
  zero-pep-proxy: the gated Postgres test of the revocations fails at its own
  address
status: To Do
assignee: []
created_date: '2026-12-13T10:57:00Z'
labels:
  - go
  - pep
  - tests
dependencies: []
references:
  - docs/design/testing.md
priority: medium
type: bug
ordinal: 530000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
TestRevocations_ReachTheOtherReplicaOverPostgres (go/pep/proxy/cmd/zero-pep-proxy/revocations_pg_test.go) hands databaseOf the URL of PEP_PG_DSN with its user, which databaseOf refuses since TASK-447, and no file reader. With PEP_PG_DSN set it fails before it opens anything; no recipe sets the variable, so nobody saw it. Found on 2026-12-13 with TASK-531.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The test takes its database from pgEnv as the migration test does, and passes against PostgreSQL
- [ ] #2 A just recipe runs the proxy's tests gated on PEP_PG_DSN
<!-- AC:END -->
