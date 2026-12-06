---
id: TASK-515
title: >-
  servers.md rule 32: a secret made at run time is shared sealed, volatile, and
  never counted twice
status: Done
assignee: []
created_date: '2026-12-06 09:43'
labels: []
dependencies: []
ordinal: 513000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Maintainer, 2026-12-06: the decisions on the ZETA/ASL channel over many pods (zeta-pep-proxy-go docs/spike-asl.md, sections 6a and 6b) as a rule for every server: sealing above the store under a key of the server's own, one key-encryption key that wraps the root alone, short lives in place of a keychain, loss as a normal case, and a counter that must not repeat counted in blocks claimed from the store.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 docs/design/servers.md has rule 32
- [ ] #2 CLAUDE.md counts 32 rules
<!-- AC:END -->
