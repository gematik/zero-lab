---
id: TASK-541
title: 'kv/valkey: a backend of the ephemeral class on Valkey'
status: To Do
assignee: []
created_date: '2026-12-15T06:16:00Z'
labels:
  - go
dependencies: []
priority: low
ordinal: 538000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
zeta-pep-proxy's measurements (its docs/spike-scaling.md, TASK-74 to TASK-76, 2026-12-15) had Valkey as the store with the highest ceiling (29 000 inserts a second against 20 000 on PostgreSQL), the smallest penalty per request and nothing to clean, at the price of a record that may be lost in a failover: replication is asynchronous. The maintainer put it into the backlog on 2026-12-15 and chose PostgreSQL first for zeta-pep-proxy; this is for a deployment whose number of pods or load asks for it. A backend of kv.Ephemeral alone, on the standard library (the commands needed are SET with NX and PX, GET, GETDEL, DEL; the spike's client was 150 lines), with TLS and authentication as server rule 29 has them, held to kvtest as far as an ephemeral store is. To decide there first: which of kv's promises it makes (no transactions, no feed, no keychain, no Keys by prefix without SCAN), and how it finds a new primary after a failover (Sentinel, or a Service that follows it), which the spike's client could not.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Decided and written down: what of kv.Store a Valkey backend has, and what a consumer gets for the rest
- [ ] #2 kv/valkey passes the part of kvtest that an ephemeral store has to, against Valkey 8 with TLS
- [ ] #3 After a failover to a replica the store serves again by itself, shown by a test
<!-- AC:END -->
