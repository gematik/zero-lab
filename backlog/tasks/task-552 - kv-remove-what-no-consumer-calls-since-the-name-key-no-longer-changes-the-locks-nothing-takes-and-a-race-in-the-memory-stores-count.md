---
id: TASK-552
title: >-
  kv: remove what no consumer calls since the name key no longer changes, the
  locks nothing takes, and a race in the memory store's count
status: Done
assignee: []
created_date: '2026-12-21T07:41:00Z'
updated_date: '2026-12-21T07:53:00Z'
labels:
  - kv
  - chore
dependencies: []
priority: medium
ordinal: 549000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
backlog/docs/doc-11, findings 4, 5 and 9. zeta-authserver decided (its decision-41, 2026-12-21) that a store has one name key for its life and that replicas agree on nothing about the keychain entry in force; it seals records again where they are and renames none. No consumer (zero-lab/go, zeta-authserver, zeta-pep-proxy, zeta-admin-tools; non-test code) calls Resealer.Rename, Resealer.SealedBy for one key, WithKeychainAgreement or Keychain.Ready, and nobody asserts the exported Resealer as a whole. Keyring and Keychain hold a sync.RWMutex whose write lock nothing takes since TASK-396 (read once, at start). memoryStore.CountMarkedOther reads len(s.items) without the lock. Stale comments: kv.go's package comment, sealed.go:126, postgres/bus.go:40 (Stage 3), the two OpenDB comments.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Rename, SealedBy, WithKeychainAgreement and Ready are gone with their tests and the lines of docs/hosts.md that name them; Keyring and Keychain have no mutex; the race is gone under -race; the comments say what is so
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
On the branch refactor/kv-dead-api, not merged: Resealer.Rename, WithKeychainAgreement and Keychain.Ready are gone with their tests (keychain_test.go, kvtest.Resealer, the name-of-before records of kvtest's pods suite) and the two lines of docs/hosts.md; Keyring and Keychain have no mutex; memoryStore.CountMarkedOther no longer reads the map's length outside the lock; kv.go's package comment, sealed.go's comment on events and postgres/bus.go's Stage 3 say what is so. Kept, against the task's first wording: Resealer.SealedBy for one key, which no consumer calls but the contract suites observe by. Not touched: the order of NameKeys and the rule that an entry has a name key, which go with a place of the name key's own (zeta-authserver TASK-413); the OpenDB comments, which go with TASK-554. 199 lines less, 23 more. Checks: go test -race in go/kv, just kv-postgres-test, just kv-mariadb-test, just check-changed. An API removal: kv's next tag is a minor above v0.15.0, and zeta-authserver at its commit 5a3e272 and after builds against it; zeta-authserver before that commit, zeta-pep-proxy and zeta-admin-tools use none of what went.
<!-- SECTION:FINAL_SUMMARY:END -->
