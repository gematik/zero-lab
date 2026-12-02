---
id: TASK-469
title: 'egress: the warnings of an accepted server reach the host'
status: Done
assignee: []
created_date: '2026-12-01T06:04:00Z'
updated_date: '2026-12-02 17:44'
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
- [x] #1 Options takes a hook called with the host and the verdict of every judged handshake, reused verdicts included
- [x] #2 A test proves a handshake accepted with revocation_unavailable calls the hook with that warning
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Options.Observe(host, verdict) is called for every verdict the profile reaches in VerifyConnection, accepted or refused, reused ones included; a path or name crypto/tls refuses itself never reaches it. TestServerRule14_TheHostHearsTheWarningsOfAnAcceptedServer. Wiring it into the hosts' logs and metrics is TASK-473. Released in go/egress v0.1.0.
<!-- SECTION:FINAL_SUMMARY:END -->
