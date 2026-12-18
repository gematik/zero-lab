---
id: TASK-548
title: >-
  kv: wrap the entries of a keychain anew under another key-encryption key,
  without changing their keys
status: To Do
assignee: []
created_date: '2026-12-18T11:35:00Z'
labels:
  - go
dependencies: []
ordinal: 545000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found in zeta-admin-tools on 2026-12-18 (zeta-authserver decision-35): a ZETA Guard without an HSM has a keychain whose entries are wrapped without a key-encryption key (kekId none), and one that gets an HSM has them wrapped by the key in it by secrets wrap, so that the records sealed under them still open. kv v0.15.0 can add an entry and cannot wrap one anew: zeta-admin-tools does it itself (keychain.go, wrapKeychain), and copies kv's associated data of an entry for it, with the escaping of encoding/json v1 that kv writes it with. That copy breaks without a sign when kv changes what an entry binds. Wanted: a function of kv that takes a keychain, the Unwrapper it opens with and the Wrapper and key id it is to be wrapped by, and returns the keychain with the same entries, ids, versions and times.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 kv wraps a keychain's entries anew, and a test opens the result with the new key alone and finds the same keys
- [ ] #2 zeta-admin-tools uses it in place of its copy (a note for its next change)
<!-- AC:END -->
