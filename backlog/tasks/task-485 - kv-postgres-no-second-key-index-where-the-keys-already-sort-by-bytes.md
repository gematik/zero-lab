---
id: TASK-485
title: 'kv/postgres: no second key index where the keys already sort by bytes'
status: To Do
assignee: []
created_date: '2026-12-03 18:40'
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
- [ ] #1 A kv table on a database with collation C has one index over key, and prefix reads and ordered walks are ranges of it (pool_test.go's plan check)
- [ ] #2 A kv table on a database with another collation keeps prefix reads and ordered walks as index ranges
- [ ] #3 An existing table with both indexes is brought to one by a numbered migration, safe under replicas of the version before
- [ ] #4 kv_cache follows the same rule
<!-- AC:END -->
