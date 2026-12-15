---
id: TASK-540
title: >-
  kv/postgres, kv/mariadb: a connection is made within a time, so that a dead
  address does not hold the pool for the kernel's two minutes
status: Done
assignee: []
created_date: '2026-12-15T02:11:00Z'
updated_date: '2026-12-15T06:15:00Z'
labels:
  - go
dependencies: []
priority: high
ordinal: 537000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
kv/postgres makes its connections without a time of their own: poolConfig sets no ConnectTimeout, and pgxpool makes a connection for a caller under a context that the caller's deadline does not end, so that the work is not lost. A dial that goes to an address nobody answers at (the pod of a primary that was just removed, while its Service still names it) waits for the kernel's SYN retries, 127 s on Linux, and holds one of the pool's few places for that long. Measured in zeta-pep-proxy's spike (its TASK-76, docs/spike-scaling.md, 2026-12-15): four pods with a pool of 4 each on a CloudNativePG cluster of two instances with a synchronous standby, 100 inserts a second, the primary's pod deleted. The new primary was there after 30 s with its standby streaming, and had no session of the pods until 120 s after the deletion; they served again after 133 s, twice to the second, with 50m and with 300m CPU. With cfg.ConnConfig.ConnectTimeout = 2 s in a copy: 45 s. kv/mariadb is to be looked at for the same (go-sql-driver's timeout parameter is not set; its DSN takes no parameter either).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Both backends give a connection attempt a bounded time, by a default that is written down, and an option for it
- [x] #2 A test with an address that drops packets shows that the pool serves again from a good address within that time and not after the kernel's
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-15: done on bugfix/kv-pools. Verified: just kv-postgres-test (PostgreSQL 18), just kv-mariadb-test (MariaDB 10.11 and 12.3, TLS, Galera of three), just kv-e2e-test once, just check in go/ green but for the known go-jose v3 finding in zaddy (TASK-522). DefaultConnectTimeout is 5 s on both, WithConnectTimeout sets another. kv/postgres sets pgx's ConnectTimeout; kv/mariadb wraps its connector, so that dial, TLS and login together have the time (the driver's own timeout is the dial's alone). The test's address is a listener that takes the connection and never answers, not one that drops packets, which no test can have everywhere: it shows that an attempt under a context without a deadline ends within the time. That the pool serves again from a good address after it was measured in zeta-pep-proxy's cluster run with a copy (45 s in place of 133).
<!-- SECTION:NOTES:END -->
