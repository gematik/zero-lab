---
id: TASK-468
title: >-
  egress: the revocation budget fits in the TLS handshake timeout and a silent
  responder leaves time for the CRL
status: To Do
assignee: []
created_date: '2026-12-01T06:04:00Z'
labels:
  - go
  - security
dependencies: []
references:
  - go/egress/client.go
  - go/egress/verifier.go
priority: medium
type: bug
ordinal: 470000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Security review 2026-12-01. The egress transport is cloned from http.DefaultTransport (TLSHandshakeTimeout 10 s), and DefaultRevocationTimeout is 10 s too, started inside VerifyConnection, with one context for OCSP and CRL. A responder that drops packets uses the whole budget: the CRL is never asked and net/http ends the handshake with a timeout. So whether TLSV-044 accepts with revocation_unavailable or the connection fails depends on how the network fails (refused: quick accept; silent: 10 s and an error).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The revocation budget is below the transport's TLS handshake timeout by construction
- [ ] #2 Each source has its own share of the budget, so the CRL is asked when the OCSP responder is silent
- [ ] #3 A test with a responder that accepts and never answers proves the CRL fallback, and the verdict with revocation_unavailable when the CRL host is silent too
<!-- AC:END -->
