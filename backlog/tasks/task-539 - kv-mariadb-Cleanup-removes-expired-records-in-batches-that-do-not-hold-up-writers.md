---
id: TASK-539
title: >-
  kv/mariadb: Cleanup removes expired records in batches that do not hold up
  writers
status: To Do
assignee: []
created_date: '2026-12-14T23:25:00Z'
labels:
  - go
dependencies: []
priority: high
ordinal: 536000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
kv/mariadb's Cleanup is one statement, DELETE FROM kv WHERE expired (mariadb.go), for however many records have expired; kv/postgres removes them in batches with FOR UPDATE SKIP LOCKED (TASK-430). Measured in zeta-pep-proxy's spike (its TASK-74, docs/spike-scaling.md, 2026-12-14): a table of 1.7 million records expiring over six minutes, 4 800 SetIfAbsent a second from 16 stores with a pool of 8 each, Cleanup every 10 s from one of them. On MariaDB 11 the inserts stood behind the delete: median 2.5 s, 66 773 of them ran into their deadline of 10 s, in the durable class and in the ephemeral one alike. On PostgreSQL 18 the same run kept its median (0.7 ms; 99 % 98 ms durable, 2.6 ms ephemeral). Without Cleanup running the same inserts take 0.6 ms at the median on MariaDB.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Cleanup deletes in batches of a bounded size, each its own transaction, and returns the sum
- [ ] #2 Inserts beside a Cleanup of some hundred thousand expired records keep their latency within a bound that a test or a recorded measurement shows
- [ ] #3 kv_feed is cleaned the same way
<!-- AC:END -->
