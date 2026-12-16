---
id: TASK-543
title: >-
  kv/mariadb: what a transaction does after a lost statement takes effect
  outside it
status: Done
assignee: []
created_date: '2026-12-16T09:49:00Z'
updated_date: '2026-12-16T13:34:00Z'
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
- [x] #1 After a statement of a transaction failed in the database, no later call of tx sends a statement, and Tx returns the error or runs the function again, also when the function returned nil
- [x] #2 kvtest proves it in memory, on PostgreSQL, MariaDB and Galera with a function that goes on after an error
- [x] #3 The release notes name the defect and the versions concerned
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-16: fixed in mariaTx: after the first error of the database no statement is sent, and Tx runs the function again when the transaction was lost, or returns the error, also when the function returned nil. The contract test also showed that Tx returned nil for a transaction whose first writes were gone.
The new test of kvtest.Tx fails on MariaDB without the fix and passes with it; kv-postgres-test and kv-mariadb-test (10.11, 12.3, three Galera nodes) and check-changed passed. No host calls Tx today: searched in zero-lab and the four ZETA programs.

Full check of 2026-12-16: every step passed but vuln, which has the known go-jose v3 findings in zaddy alone (TASK-522); api-lint was skipped without its ruleset.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
kv/mariadb sends nothing after a transaction failed: mariaTx keeps the first error of the database, and Tx runs the function again or returns the error. Proven by kvtest.Tx in memory, on PostgreSQL, MariaDB 10.11 and 12.3 and through three Galera nodes. To be released as go/kv/mariadb v0.7.1.
<!-- SECTION:FINAL_SUMMARY:END -->
