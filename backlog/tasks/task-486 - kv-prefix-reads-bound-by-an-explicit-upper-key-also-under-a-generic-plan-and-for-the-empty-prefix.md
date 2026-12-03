---
id: TASK-486
title: >-
  kv: prefix reads bound by an explicit upper key, also under a generic plan and
  for the empty prefix
status: To Do
assignee: []
created_date: '2026-12-03 19:08'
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
- [ ] #1 On PostgreSQL a walk under a generic plan reads only the range of its prefix
- [ ] #2 On MariaDB the empty prefix reads the primary key in order without a filesort
- [ ] #3 A prefix without a successor (empty, all 0xFF) still returns every key under it
<!-- AC:END -->
