---
id: TASK-554
title: >-
  kv: what its consumers write themselves: the ids of a key ring, a bound for
  the memory store, Reap with a logger, waiting for the database, one struct of
  options for both backends
status: To Do
assignee: []
created_date: '2026-12-21T07:41:00Z'
labels:
  - kv
  - enhancement
dependencies: []
priority: medium
ordinal: 551000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
backlog/docs/doc-11, finding 7 and 8. zeta-pep-proxy parses the key ring a second time (internal/host/store.go:391-409; TASK-549), has a memory store of its own for want of a bound (memorystore.go, 106 lines) and repeats Reap because kv's logs through the global logger. zeta-authserver (internal/host/database.go) and zeta-pep-proxy (store.go) each open the database with about 80 lines of the same: the switch between the backends' two sets of eight option functions, and the wait while the database starts, for which the authorization server imports pgconn. A kv.Database struct both backends accept and a kv.WhenReachable take both away. The DSN and TLS policy is written in postgres/conn.go and mariadb/mariadb.go and has drifted (a database name required by one, WithPoolSize taken by one OpenDB): one internal package for it. Not a shared SQL store: the statements differ in nearly every line.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Each is built or the task says why not; zeta-authserver TASK-407 and zeta-pep-proxy TASK-98 name the versions that have them
<!-- AC:END -->
