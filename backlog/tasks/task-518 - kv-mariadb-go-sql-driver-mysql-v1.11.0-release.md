---
id: TASK-518
title: 'kv/mariadb: go-sql-driver/mysql v1.11.0, release'
status: Done
assignee: []
created_date: '2026-12-06 11:06'
updated_date: '2026-12-06 11:23'
labels:
  - kv
dependencies: []
priority: medium
ordinal: 516000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Requested for zeta-authserver-go TASK-290 (maintainer agreed, 2026-12-06). v1.11.0 adds github.com/klauspost/compress (protocol compression; unsafe, amd64 assembly), approved by the maintainer on 2026-12-06.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 kv/mariadb requires go-sql-driver/mysql v1.11.0 with the reason and approval of the new transitive dependency recorded
- [x] #2 The gated MariaDB suites pass and the release is tagged
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
kv/mariadb v0.6.1 on go-sql-driver/mysql v1.11.0, with github.com/klauspost/compress approved; just kv-mariadb-test green (10.11, 12.3, Galera, pods), golangci-lint, modernize and tests of kv/mariadb, pdp, pep/proxy green; tagged go/kv/mariadb/v0.6.1 and pushed.
<!-- SECTION:FINAL_SUMMARY:END -->
