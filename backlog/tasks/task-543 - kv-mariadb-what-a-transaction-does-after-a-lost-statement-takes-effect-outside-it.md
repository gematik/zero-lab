---
id: TASK-543
title: >-
  kv/mariadb: what a transaction does after a lost statement takes effect
  outside it
status: To Do
assignee: []
created_date: '2026-12-16T09:49:00Z'
labels:
  - go
  - kv
  - security
dependencies: []
priority: high
type: bug
ordinal: 540000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
When MariaDB ends a transaction as a deadlock (1213) it has rolled all of it back, and the connection is in autocommit again. mariaTx (go/kv/mariadb/feed.go) goes on sending: a function given to Tx that does not return at the first error of tx has its later writes and events committed one by one, although Tx returns an error or runs the function again. The contract of kv.Transactor says that all of it takes effect or nothing.

Seen on 2026-12-16 on MariaDB 12.3 with two transactions that lock two records crosswise: both functions ended in an error, and the record the loser wrote after its deadlock was there. Through three Galera nodes a test published 276 events for 160. PostgreSQL is not concerned: it refuses every statement of a transaction after an error. Released in go/kv/mariadb up to v0.7.0. A host that returns every error of tx at once is not concerned.

Proposed: mariaTx keeps the first database error and returns it from every later call without a statement, and Tx does not commit after one, also when the function returns nil.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 After a statement of a transaction failed in the database, no later call of tx sends a statement, and Tx returns the error or runs the function again, also when the function returned nil
- [ ] #2 kvtest proves it in memory, on PostgreSQL, MariaDB and Galera with a function that goes on after an error
- [ ] #3 The release notes name the defect and the versions concerned
<!-- AC:END -->
