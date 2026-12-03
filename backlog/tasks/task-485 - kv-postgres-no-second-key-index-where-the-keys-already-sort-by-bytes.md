---
id: TASK-485
title: 'kv/postgres: no second key index where the keys already sort by bytes'
status: Done
assignee: []
created_date: '2026-12-03 18:40'
updated_date: '2026-12-03 19:32'
labels:
  - kv
  - go
  - performance
dependencies: []
references:
  - go/kv/postgres/postgres.go
priority: low
ordinal: 484000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Step 2 of kv/postgres (keyIndexSQL, go/kv/postgres/postgres.go:77) creates idx_kv_key_c ON kv (key COLLATE "C"), beside the primary key kv_pkey, so that prefix reads and ordered walks are a range of an index in a database whose collation is not C. Where the database (or the column) already has the collation C, kv_pkey is the same index: on zeta-authserver-go's zeta-go.t20r.cloud (CloudNativePG, datcollate C, 2026-12-03) kv_pkey and idx_kv_key_c are 184 kB each, 1037 rows, the second about 14 % of the table's 1.3 MB with indexes, written on every insert, update and delete. The same holds for idx_kv_cache_key_c on kv_cache (ephemeral.go:48). Options: give the column the collation C (key text COLLATE "C" for a new table, so that the primary key serves prefixes and order and no second index is needed; an existing table changed by a step that rebuilds the primary key), or create the second index only where the column's collation is not C. Either keeps the plans of pool_test.go (a range of an index, no Seq Scan) and the order by bytes of every backend.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A kv table on a database with collation C has one index over key, and prefix reads and ordered walks are ranges of it (pool_test.go's plan check)
- [x] #2 A kv table on a database with another collation keeps prefix reads and ordered walks as index ranges
- [x] #3 kv_cache follows the same rule
- [x] #4 An existing table with both indexes is brought to one by a numbered step, bounded in how long it waits for its lock, with the column's statistics taken again (a replica of a release before 5 meets 'cached plan must not change result type'; accepted, nothing of it runs in production)
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Measured on Postgres 18 (2026-12-03):
- Dropping idx_kv_key_c alone, on a database of collation C, keeps the prefix a range of kv_pkey but not the order: the planner tells orderings apart by collation, so a walk with LIMIT sorts the whole prefix on every page. Not taken.
- The column in COLLATE "C" makes kv_pkey serve range and order on any database collation, with one index.
Done:
1. Step 5, an expand step by the maintainer's word (nothing of a release before runs in production): lock_timeout 5s; DROP INDEX idx_kv_key_c and idx_kv_cache_key_c; ALTER COLUMN key TYPE text COLLATE "C" on kv and kv_cache (no table rewrite, primary keys rebuilt under an exclusive lock); ANALYZE both, since the change of type drops the column's statistics.
2. MariaDB: VARBINARY primary key already the one index; its two statements become constants so a test can explain them.
3. Tests: Task485 plan test on C, the image's collation and ICU de-DE (one index per table, prefix a range of the primary key, walk without Sort, keys in byte order); the Task430 test pinned to step 4; MariaDB EXPLAIN test (range on PRIMARY, no filesort).
4. Review by a second agent: keyOut and a survival test dropped as guarding a state an expand step cannot reach; ANALYZE, lock_timeout, lock comment, ICU case and gofmt from it; the generic-plan and empty-prefix gaps predate this and are their own task.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-03, maintainer: no production system runs a release before this one, so no rollout to protect. Step 5 is an expand step, applied by Migrate and WithMigrate alike; a replica of a release before 5 that is still running meets 'cached plan must not change result type' once per statement returning a key and connection. Criterion #3's 'safe under replicas of the version before' is narrowed to that, openly. keyOut stays: this release's prepared statements survive the step.

Verified 2026-12-03 on the final code: just kv-postgres-test and just kv-mariadb-test (with Galera) pass; just kv-e2e-test passed before the last lint-only test changes; just check-changed 0 issues. Task485 tests ran on collation C, the image's and ICU de-DE, none skipped. A Galera run once lost a login in kvtest.Logins (transaction path, untouched here): TASK-487. Generic-plan and empty-prefix gaps: TASK-486.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Step 5 of kv/postgres puts the key column of kv and kv_cache in the collation C and drops idx_kv_key_c and idx_kv_cache_key_c: the primary key is the one index over the keys and serves prefixes and walks in order without a sort on databases of collation C, the image's and ICU de-DE (TestPostgres_Task485OneIndexOverTheKeysServesPrefixAndOrder). The step bounds its lock wait (lock_timeout 5s) and analyzes both tables again. An expand step by the maintainer's word: no release before it runs in production. kv/mariadb's binary primary key already is the one index (TestMariaDB_Task485OneIndexOverTheKeysServesPrefixAndOrder). Reviewed by a second agent; its findings applied or filed as TASK-486. Galera lost-login flake filed as TASK-487. Verified: just kv-postgres-test, just kv-mariadb-test, just kv-e2e-test, just check-changed.
<!-- SECTION:FINAL_SUMMARY:END -->
