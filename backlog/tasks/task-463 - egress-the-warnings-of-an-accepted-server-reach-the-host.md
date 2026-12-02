---
id: TASK-463
title: 'egress: the warnings of an accepted server reach the host'
status: To Do
assignee: []
created_date: '2026-12-01T06:04:00Z'
labels:
  - go
  - security
dependencies: []
references:
  - go/egress/verifier.go
  - docs/design/servers.md
priority: medium
type: enhancement
ordinal: 471000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Security review 2026-12-01. A network attacker who blocks the plain-http OCSP and CRL fetches gets a revoked certificate accepted with the warning revocation_unavailable (TLSV-044's deviation). verifyConnection (verifier.go) reads Verdict.Valid() only and NewClient gives no access to the verdict, so every host of the egress client drops the warnings: no log, no metric (rule 14). The strict mode is TASK-425 AC 5; this is only about seeing the warnings.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Options takes a hook called with the host and the verdict of every judged handshake, reused verdicts included
- [ ] #2 A test proves a handshake accepted with revocation_unavailable calls the hook with that warning
<!-- AC:END -->
