---
id: TASK-538
title: >-
  kv/mariadb: the pool has a bound and keeps its connections, as kv/postgres's
  does
status: To Do
assignee: []
created_date: '2026-12-14T23:25:00Z'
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
- [ ] #1 kv/mariadb bounds its open connections and keeps as many idle as it may open, by a default that is written down
- [ ] #2 Both backends take the size of the pool as an option, so that pods times pool stays below what the database allows
- [ ] #3 A test with more statements in flight than the pool holds shows that no connection is made beyond the bound and none is closed and dialled again between statements
<!-- AC:END -->
