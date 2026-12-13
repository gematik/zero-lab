---
id: TASK-531
title: >-
  kv/postgres: Open refuses the durable class without a synchronous standby
  unless the operator accepts it
status: Done
assignee: []
created_date: '2026-12-13T10:53:00Z'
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
ordinal: 529000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Server rule 13 asks that a write of security state is confirmed only once a second zone has it. kv/postgres neither says so nor looks: with an asynchronous standby that is promoted, Take of a code and SetIfAbsent of a jti succeed on the new primary although they did on the old one. Maintainer, 2026-12-13: Open refuses, with an explicit exception for a database without synchronous standbys (development, compose, or a service that replicates below the database).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Open of the durable class refuses a database whose synchronous_standby_names is empty; WithNoSyncStandbyAccepted opens it and logs the acceptance; the ephemeral class does not ask
- [x] #2 With a standby configured Open needs no option, and a write no standby confirms is an error at its deadline, never a success
- [x] #3 zero-pep-proxy and zero-pdp have a setting for the acceptance, off unless set, true the only value, and name it when the start fails
- [x] #4 hosts.md says what rule 13 asks of PostgreSQL and MariaDB, what Open checks and what it cannot see
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
kv/postgres: checkStandby beside checkFlush, ErrNoSyncStandby, the option; tests on the plain and on the TLS database. Then the two hosts, their documents and compose files, hosts.md. just kv-postgres-test, the proxy's Postgres tests, just check-changed.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
checkStandby runs after checkFlush for the durable class. The option speaks of no synchronous standby rather than of a single node, since a managed service may replicate below the database with the setting empty.
Limits: the setting is read at Open alone; zones, the choice of the failover tool and fencing are the operator's (hosts.md). MariaDB is documented, not checked.
A deployment without synchronous standbys no longer starts until PEP_DATABASE_NO_SYNC_STANDBY_ACCEPTED or DATABASE_NO_SYNC_STANDBY_ACCEPTED is set: for the release notes. The hosts need the next kv/postgres release before they build outside the workspace.
Verified: just kv-postgres-test; the refusal test fails with the check taken out; the proxy's migration test against PostgreSQL 18; just check-changed. The proxy's revocation test against Postgres fails as before this change (TASK-532).
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Open of the durable class refuses a PostgreSQL without a synchronous standby unless WithNoSyncStandbyAccepted is given; zero-pep-proxy and zero-pdp have a setting for it. Verified by just kv-postgres-test and the proxy's migration test on PostgreSQL 18. just check in go/ before the merge: every step passes; govulncheck with Go 1.27.5 is clean but for go-jose v3 in zaddy, the known exception of TASK-522. Left out: the proxy's revocation test against Postgres, broken before (TASK-532). For the release notes: deployments without a synchronous standby do not start until the setting is made. Merged without a pull request by the maintainer's decision.
<!-- SECTION:FINAL_SUMMARY:END -->
