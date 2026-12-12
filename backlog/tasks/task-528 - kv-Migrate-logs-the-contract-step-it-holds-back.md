---
id: TASK-528
title: 'kv: Migrate logs the contract step it holds back'
status: To Do
assignee: []
created_date: '2026-12-12T19:34:00Z'
labels:
  - kv
  - go
dependencies: []
references:
  - docs/design/servers.md
  - go/kv/docs/hosts.md
priority: low
type: enhancement
ordinal: 526000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Without Contract(), Migrate stops before the first contract step. schema.Pending returns that step as held (go/kv/schema/schema.go), but both backends discard it: migrateOne in go/kv/postgres/migrate.go and migrate in go/kv/mariadb/migrate.go. The caller sees only the version reached, so an operator cannot tell a database that has every step from one that waits for its contract step. Expand steps that follow the held step wait with it, and a release that needs one of them does not start (server rule 22).

No released step is a contract step yet; this is to be in place before the first one.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Migrate without Contract() that stops before a contract step logs the version and name of that step and that it waits for Contract(), once per call, in kv/postgres and kv/mariadb, whether or not the call applied steps before it
- [ ] #2 Nothing is logged about a held step when none is pending, when To stops before it, or when Contract() is given
- [ ] #3 Open with WithMigrate() logs the held step in the same way
- [ ] #4 Tests of both backends prove it; the steps applied and the version returned are unchanged
<!-- AC:END -->
