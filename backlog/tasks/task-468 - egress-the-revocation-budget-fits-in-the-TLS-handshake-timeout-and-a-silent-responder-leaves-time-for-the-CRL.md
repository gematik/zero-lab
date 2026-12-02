---
id: TASK-468
title: >-
  egress: the revocation budget fits in the TLS handshake timeout and a silent
  responder leaves time for the CRL
status: Done
assignee: []
created_date: '2026-12-01T06:04:00Z'
updated_date: '2026-12-02 17:43'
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
- [x] #1 The revocation budget is below the transport's TLS handshake timeout by construction
- [x] #2 Each source has its own share of the budget, so the CRL is asked when the OCSP responder is silent
- [x] #3 A test with a responder that accepts and never answers proves the CRL fallback, and the verdict with revocation_unavailable when the CRL host is silent too
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Options.RevocationTimeout became OCSPTimeout (3 s, Firefox's soft-fail timeout; gematik's 5 s in gemSpec_Perf A_21340-02/A_26536 are server-side abort times) and CRLTimeout (5 s); WebVerifier gives each source its own deadline per verification (budgeted fetcher), and NewTransport's TLSHandshakeTimeout is net/http's 10 s plus both. TestTLSV044ASilentResponderLeavesTheCRLItsTime (failed before: the silent responder used the whole budget) and TestTLSV044TheRevocationBudgetFitsInTheHandshakeTimeout. Released in go/egress v0.1.0; hosts exposing the timeouts in their config is TASK-473.
<!-- SECTION:FINAL_SUMMARY:END -->
