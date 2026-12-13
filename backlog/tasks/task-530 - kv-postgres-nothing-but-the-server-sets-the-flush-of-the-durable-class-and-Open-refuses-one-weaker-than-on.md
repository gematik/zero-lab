---
id: TASK-530
title: >-
  kv/postgres: nothing but the server sets the flush of the durable class, and
  Open refuses one weaker than on
status: Done
assignee: []
created_date: '2026-12-13T10:04:00Z'
updated_date: '2026-12-13T13:52:00Z'
labels:
  - go
  - kv
  - security
dependencies: []
references:
  - docs/design/servers.md
  - go/kv/docs/hosts.md
priority: high
type: bug
ordinal: 528000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
poolConfig in go/kv/postgres/conn.go says that what the driver takes from the environment is not used, but pgxpool.ParseConfig puts PGOPTIONS, PGTZ, PGAPPNAME and the parameters of a PGSERVICE file into RuntimeParams, and they stay there. With PGOPTIONS='-c synchronous_commit=off' the writes of the durable class do not wait for the flush: after a crash of the database a used authorization code, refresh token or jti may be good again (server rule 11). A setting of the role, the database or the server does the same, and Open does not look.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 No session parameter reaches the connections of a store, a bus or OpenDB from the environment or a service file
- [x] #2 Open of the durable class refuses a database where synchronous_commit is weaker than on (off, local, remote_write) for its user, and names the setting; on and remote_apply are taken as they are
- [x] #3 Open of the ephemeral class does not depend on the setting
- [x] #4 Tests named after rule 11 prove it and fail without the fix; hosts.md says what the host's database has to have
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. Tests first: the configuration under PG* variables and a service file; a write under PGOPTIONS; Open on a database with each setting.
2. poolConfig empties RuntimeParams; open checks synchronous_commit for the durable class, beside the schema check.
3. hosts.md; just kv-postgres-test and just check-changed.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
poolConfig empties RuntimeParams; open runs checkFlush for the durable class after the schema check. The setting is refused rather than overruled, since a fixed on would weaken remote_apply.
Behaviour that changes for hosts: PGAPPNAME, PGTZ and a search_path by PGOPTIONS no longer act; a deployment with synchronous_commit off, local or remote_write no longer starts.
Limits: the setting is read at Open alone; whether a synchronous standby exists (server rule 13) is not checked.
Verified: the three new tests fail without the fix and pass with it; just kv-postgres-test (PostgreSQL 18, TLS included) and just check-changed in go/ pass. just check runs before the merge.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
A store, a bus and OpenDB take no session parameter from the environment or a service file, and Open of the durable class refuses synchronous_commit off, local or remote_write. Verified by tests that fail without the fix and by just kv-postgres-test on PostgreSQL 18. just check in go/ before the merge: every step passes; govulncheck with Go 1.27.5 is clean but for go-jose v3 in zaddy, the known exception of TASK-522. Merged without a pull request by the maintainer's decision.
<!-- SECTION:FINAL_SUMMARY:END -->
