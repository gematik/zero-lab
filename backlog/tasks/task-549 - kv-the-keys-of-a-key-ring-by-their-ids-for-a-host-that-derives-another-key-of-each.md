---
id: TASK-549
title: >-
  kv: the keys of a key ring by their ids, for a host that derives another key
  of each
status: To Do
assignee: []
created_date: '2026-12-18T11:55:00Z'
labels:
  - go
dependencies: []
ordinal: 546000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found in zeta-pep-proxy on 2026-12-18 (its TASK-93): the proxy names what a rate limit counts by an HMAC under a key derived of each key of the ring that seals its store, so that replicas count together while the ring changes. kv.Keys shows the key that seals alone, so the proxy reads the ring's file a line at a time through kv.ParseKeyring (host.ParseStoreKeys). Wanted: the keys of a Keyring with their ids, the sealing one first, or a derivation of a named sub-key of each, so that a host need not know the file's format.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A host gets every key of a ring, or a sub-key of each, from kv
<!-- AC:END -->
