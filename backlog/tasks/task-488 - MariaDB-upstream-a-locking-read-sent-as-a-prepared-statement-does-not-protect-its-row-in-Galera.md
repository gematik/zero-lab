---
id: TASK-488
title: >-
  MariaDB upstream: a locking read sent as a prepared statement does not protect
  its row in Galera
status: To Do
assignee: []
created_date: '2026-12-03 19:51'
labels:
  - external
  - kv
  - mariadb
dependencies: []
priority: low
ordinal: 487000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found under TASK-487 (2026-12-03). On MariaDB Galera 10.11, 11.4 and 12.3 with three writing nodes, transactions at REPEATABLE READ that read two rows with SELECT ... FOR UPDATE as a prepared statement (COM_STMT_EXECUTE, a bound key) and then update both lose updates: of 180 increments of a counter by 9 clients through the three nodes, up to 10 are lost in about half the runs, every transaction committing without error; wsrep_sync_wait 7 or 0 makes no difference. The same reads as text (COM_QUERY, key as a literal) never lost one. One row alone did not lose. Table shape does not matter. kv/mariadb sends its locking reads as text since TASK-487. Report to MariaDB's Jira (MDEV) with the reproduction: raw database/sql test of TASK-487's investigation (two rows 'c' and 's', VARBINARY key; read both FOR UPDATE by parameter, update both, commit; retry on 1213). Ask whether prepared locking reads are expected to be BF-abortable by appliers. Once a fixed version is known, kv/mariadb may go back to parameters for them.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 An MDEV issue is filed with the reproduction, linked here
- [ ] #2 MariaDB's answer is recorded, and whether kv/mariadb can return to bound parameters for locking reads
<!-- AC:END -->
