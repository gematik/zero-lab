---
id: TASK-487
title: 'kv/mariadb: a login lost through Galera writing nodes in kvtest.Logins'
status: To Do
assignee: []
created_date: '2026-12-03 19:22'
labels:
  - kv
  - mariadb
  - galera
dependencies: []
priority: high
ordinal: 486000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Seen 2026-12-03 on feat/kv-postgres-one-key-index (TASK-485) in just kv-mariadb-test, the Galera run: TestGalera_Pods/Rule11LoginsOfOneUserThroughSeveralPods failed with 'pods_test.go:207: erika: the root counts "11" logins, of 12: <nil>'. The same suite passed earlier that day, and TASK-485 does not touch the path. kvtest.Logins (go/kv/kvtest/pods.go:1051) runs, per login, one Tx: Get user:<u>, Get clients:<u>, possibly Get client:<u>:<oldest>, then Set client, session, clients and user:<u> with the count + 1. A lost increment means two transactions through different writing nodes both read the same root and both committed: the write-set certification of Galera should have refused one (the root is written by both). Open questions: whether tx.Get takes FOR UPDATE on MariaDB as on Postgres (feed.go:98 does), whether wsrep certification covers an upsert of the same primary key in this form, whether Tx retries a certification failure (ER_LOCK_DEADLOCK) by running the function again or commits a stale read, and whether wsrep_sync_wait is in effect for the reads. Related: TASK-432 ('a record only read is not protected across writing nodes', TestGalera_Task432ARecordOnlyReadIsNotProtectedAcrossNodes) — here the record is read and written, so it must be protected. Plan: reproduce with -count=N on the Galera run, log the retries of Tx, then fix the cause; until then the guide's worked case (logins counted per user) is not safe through several writing nodes.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The cause of the lost login is found and written down, with a reproduction
- [ ] #2 A record read and written in one Tx through different Galera writing nodes is never updated twice from the same value (test with -count high enough to have reproduced the failure)
- [ ] #3 TestGalera_Pods/Rule11LoginsOfOneUserThroughSeveralPods passes repeatedly
<!-- AC:END -->
