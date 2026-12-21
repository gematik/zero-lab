---
id: TASK-553
title: >-
  kv: decide on the feed and the transactions, which no consumer uses, and on
  the bus, which one does
status: Done
assignee: []
created_date: '2026-12-21T07:41:00Z'
updated_date: '2026-12-21T08:41:00Z'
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
- [x] #1 The maintainer decides; what goes is removed with its contract suites, and doc-7 says what became of its plan
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Decided by the maintainer on 2026-12-21: the feed and the transactions go, the bus stays while zero-pep-proxy uses it. On the branch refactor/kv-dead-api, not merged. Gone: feed.go, follow.go, memory_feed.go, sealed_feed.go, sealed_tx.go, postgres/feed.go, mariadb/feed.go, kvtest/rewound.go and their tests and contract suites (Feed, Tx, TxOutside, SealedFeed, SealedEvents, Revocations, Logins, Rewound); from the stores what only they used (the memory store's topics, the sealed store's events, ErrEphemeralEvent, the poll of a follower, postgres' retry of a transaction, mariadb's lostError and the isolation level of inTxAt). Cleanup no longer touches kv_feed. No schema step changed: kv_feed and kv_topic are still created and stay unused, and their SQL is in the two migrate.go; dropping them is a contract step for later. The pods of kvtest count by Swap in place of a transaction. The Galera test of TASK-487 reads and writes in a transaction as before, through a helper for tests only (TestGalera_Task487ARecordReadAndWrittenInATransactionIsNeverWrittenFromAStaleRead): with a prepared locking read it fails in 3 of 3 runs, without it passes in 3 of 3; a version of it on Swap did not notice that bug, since Swap compares what it read. docs/hosts.md describes what is there (SetMany, Swap, SetIfAbsent, Take; the bus; after a restore the libraries notice nothing, which ErrRewound did for a follower). AGENTS.md and the comment of kv-e2e-test follow. kv's non-test code: 6,652 lines before this branch, 4,684 after (kvtest apart). doc-10's findings Z3 and Z6 were about the feed and have no object now. Checks, all on the final tree: go test -race in go/kv, just kv-postgres-test, just kv-mariadb-test (10.11, 12.3, TLS, Galera), just check-changed over kv, both backends and pep/proxy. An API removal: the next tags of kv, kv/postgres and kv/mariadb are a minor above; no consumer outside kv used what went.
<!-- SECTION:FINAL_SUMMARY:END -->
