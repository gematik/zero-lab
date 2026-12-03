---
id: TASK-487
title: 'kv/mariadb: a login lost through Galera writing nodes in kvtest.Logins'
status: Done
assignee: []
created_date: '2026-12-03 19:22'
updated_date: '2026-12-03 19:57'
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
- [x] #1 The cause of the lost login is found and written down, with a reproduction
- [x] #2 A record read and written in one Tx through different Galera writing nodes is never updated twice from the same value (test with -count high enough to have reproduced the failure)
- [x] #3 TestGalera_Pods/Rule11LoginsOfOneUserThroughSeveralPods passes repeatedly
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-03, reproduced and narrowed (MariaDB 12.3, 11.4, 10.11 Galera, three writing nodes):
- Backend level, no sealing: 9 workers x 20 Tx through three nodes, each reading a counter and a second record FOR UPDATE and writing both: about half of the runs lose 1 to 9 increments, every Tx reports success; the only errors retried are 1213 (statement and commit). One record alone never loses.
- Raw database/sql, same pattern: SELECT ... FOR UPDATE sent as a prepared statement (binary protocol, a parameter) loses updates, with wsrep_sync_wait 7 or 0; the same read as a literal (text protocol) never did (8 of 8 runs clean on each version). Table shape (key length, LONGBLOB, secondary index) does not matter; writes as prepared statements are fine.
- Fixed in a trial by the driver's InterpolateParams (every statement as text): 20 of 20 runs clean vs 10 of 20 lossy.
Reading (not proven): an applier of another node's write set takes a row over from a lock that a prepared locking read holds without aborting the local transaction, which then writes from the stale value with a last-seen seqno past the other's, and passes certification. Not a regression; an upstream report belongs with it.
Reproduction scripts kept outside the repository during the investigation.

Fix (maintainer's choice of three: hex literals; not the driver's interpolateParams, not both): the two locking reads, Tx.Get and Swap, are lockingRead(key): the key as X'<hex>' in the statement's text, no parameter. Swap locks by key alone and compares the value in Go, so no value goes into SQL text. Every other statement keeps server-side parameters.
Tests: TestGalera_Task487ARecordReadAndWrittenInATxIsNeverWrittenFromAStaleRead (10 rounds of 9 workers x 20 Tx, counter and a second record; with the fix 3 of 3 runs pass, with Tx.Get reverted to the prepared read 3 of 3 fail in round 0); TestMariaDB_Task487ALockingReadTakesNoParameter (reads the package's sources: any call with a FOR UPDATE statement and parameters fails; fails on the old feed.go:98; a hostile key ends up as hex digits only). kvtest.Logins through Galera: 40 of 40 pass (2 of 40 failed before). Upstream report: TASK-488.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Cause: on MariaDB Galera (10.11, 11.4, 12.3) a SELECT ... FOR UPDATE sent as a prepared statement does not protect its row against a write through another node; a Tx that read and wrote two records committed from an overtaken read, and kvtest.Logins lost a login. The same read as text is protected. Fix (maintainer's choice): Tx.Get and Swap read with lockingRead(key), the key as a hex literal in the statement and no parameter; Swap compares the value in Go; all other statements keep server-side parameters. Tests: TestGalera_Task487ARecordReadAndWrittenInATxIsNeverWrittenFromAStaleRead (fails 3/3 on the prepared read, passes 3/3 on the fix), TestMariaDB_Task487ALockingReadTakesNoParameter (source check, fails on the old form); kvtest.Logins through Galera 40/40. Verified: just kv-mariadb-test with Galera, just check-changed. Upstream report: TASK-488.
<!-- SECTION:FINAL_SUMMARY:END -->
