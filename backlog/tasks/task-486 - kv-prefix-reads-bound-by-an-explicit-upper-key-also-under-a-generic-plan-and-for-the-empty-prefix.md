---
id: TASK-486
title: >-
  kv: prefix reads bound by an explicit upper key, also under a generic plan and
  for the empty prefix
status: Done
assignee: []
created_date: '2026-12-03 19:08'
updated_date: '2026-12-04 15:07'
labels:
  - kv
  - postgres
  - mariadb
dependencies: []
priority: low
ordinal: 485000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found in the review of TASK-485 (2026-12-03). PostgreSQL: underPrefix bounds the range by $1 and LIKE $2; the upper bound ('< prefix successor') exists only in a custom plan, where the planner sees the pattern. Under a generic plan (plan_cache_mode, or pgx after repeated executions if the planner prefers it) the walk's index condition is key >= $1 AND key > $4, and a last page of a prefix in the middle of the key space read 200,000 rows to return none (measured, PG 18). Latent: in the review's runs the planner kept custom plans. MariaDB: Keys(ctx, "") with LIKE '%' picks idx_kv_expires_at with a filesort (measured, 10.11). Plan: pass the prefix's successor as an explicit upper bound (key COLLATE "C" < $n; none for a prefix of only 0xFF bytes or the empty one) in both backends, and skip LIKE for the empty prefix; test under plan_cache_mode = force_generic_plan.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 On PostgreSQL a walk under a generic plan reads only the range of its prefix
- [x] #2 On MariaDB the empty prefix reads the primary key in order without a filesort
- [x] #3 A prefix without a successor (empty, all 0xFF) still returns every key under it
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04: both backends bound a prefix by parameters, no LIKE: key >= prefix AND key < successor. PostgreSQL: successor by code point (C collation of UTF-8; skips surrogates), without one (empty, U+10FFFF alone) key >= $1 AND $2::text IS NULL so the later parameters keep their numbers. MariaDB: byte successor of the binary key, without one key >= ?. Tests: TestPostgres_Task486AGenericPlanReadsOnlyThePrefixsRange (PREPARE under plan_cache_mode = force_generic_plan, Index Cond >= $1 and < $2 on kv_pkey), the empty prefix's plan in TestMariaDB_Task485 (key=PRIMARY, no filesort), successor tests in both, and a kvtest contract case for a prefix ending in U+10FFFF and the empty prefix. just kv-postgres-test (PG 18) and just kv-mariadb-test (10.11, 12.3, Galera) pass.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Merged with fix/go-hosts on 2026-12-04; full just check in rust/ and go/ green; see the notes.
<!-- SECTION:FINAL_SUMMARY:END -->
