---
id: TASK-552
title: >-
  kv: remove what no consumer calls since the name key no longer changes, the
  locks nothing takes, and a race in the memory store's count
status: To Do
assignee: []
created_date: '2026-12-21T07:41:00Z'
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
- [ ] #1 Rename, SealedBy, WithKeychainAgreement and Ready are gone with their tests and the lines of docs/hosts.md that name them; Keyring and Keychain have no mutex; the race is gone under -race; the comments say what is so
<!-- AC:END -->
