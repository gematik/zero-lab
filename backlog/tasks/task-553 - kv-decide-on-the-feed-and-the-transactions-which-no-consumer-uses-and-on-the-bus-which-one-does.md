---
id: TASK-553
title: >-
  kv: decide on the feed and the transactions, which no consumer uses, and on
  the bus, which one does
status: To Do
assignee: []
created_date: '2026-12-21T07:41:00Z'
labels:
  - kv
  - chore
dependencies: []
priority: medium
ordinal: 550000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
backlog/docs/doc-11, findings 1 to 3. Feed (feed.go, follow.go, memory_feed.go, sealed_feed.go, postgres/feed.go, mariadb/feed.go: about 1,285 lines and about 1,500 of tests) and Tx (about 580 and about 700) have no consumer outside kv, tests included: doc-7 planned the feed to take the bus's place and Tx for the authorization server's client set, and the zeta servers went another way (signed revocation lists a PEP fetches; Swap and SetMany). Bus and kv/revoked (479 lines) serve zero-pep-proxy alone and have no MariaDB side. kv carries two ways of publishing for one consumer. Either zero-pep-proxy moves to the feed and bus and revoked go, or the feed goes and the bus stays; Tx goes either way unless a consumer is named. Without feed and Tx kv's non-test code is about 4,650 lines of 6,652, the memory store is memory.go alone, the sealed store forwards two optional interfaces in place of five, and pgx's LISTEN/NOTIFY is used by the bus alone.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The maintainer decides; what goes is removed with its contract suites, and doc-7 says what became of its plan
<!-- AC:END -->
