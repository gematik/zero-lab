---
id: TASK-538
title: >-
  kv/mariadb: the pool has a bound and keeps its connections, as kv/postgres's
  does
status: Done
assignee: []
created_date: '2026-12-14T23:25:00Z'
updated_date: '2026-12-15T06:15:00Z'
labels:
  - go
dependencies: []
priority: high
ordinal: 535000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
kv/mariadb opens its database with sql.OpenDB as it comes (mariadb.go, connect): no bound on open connections and two idle ones kept. Under load with more than two statements in flight every further one dials, with TLS, and closes again. Measured in zeta-pep-proxy's spike (its TASK-74, docs/spike-scaling.md, 2026-12-14): 16 stores of one process at 300 SetIfAbsent a second each against one MariaDB 11 made 55 000 connections in the run of the matrix, held 378 at once and did not keep the rate (2 048 of 4 800 a second, 167 895 errors: connection reset by peer, invalid connection). The same with SetMaxOpenConns(8) and SetMaxIdleConns(8) in a copy: 4 800 a second, median 0.6 ms, 99 % 1.5 ms, no error, 128 connections. kv/postgres has pgxpool's bound (the larger of 4 and the CPUs) and no option either; a host with many pods needs to say the size for both (question 4 of that spike).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 kv/mariadb bounds its open connections and keeps as many idle as it may open, by a default that is written down
- [x] #2 Both backends take the size of the pool as an option, so that pods times pool stays below what the database allows
- [x] #3 A test with more statements in flight than the pool holds shows that no connection is made beyond the bound and none is closed and dialled again between statements
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-15: done on bugfix/kv-pools. Verified: just kv-postgres-test (PostgreSQL 18), just kv-mariadb-test (MariaDB 10.11 and 12.3, TLS, Galera of three), just kv-e2e-test once, just check in go/ green but for the known go-jose v3 finding in zaddy (TASK-522). kv/mariadb opens DefaultPoolSize connections at the most, the larger of 4 and the CPUs as pgxpool has it, and keeps as many idle; WithPoolSize on both backends. The test counts the sessions on a database of its own: 3 after 60 statements at once with a pool of 3, and the same connection IDs after five more bursts. For kv/postgres the test shows the bound only; pgxpool keeps its connections by itself.
<!-- SECTION:NOTES:END -->
