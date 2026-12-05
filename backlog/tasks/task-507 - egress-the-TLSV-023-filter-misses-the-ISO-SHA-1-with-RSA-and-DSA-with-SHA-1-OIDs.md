---
id: TASK-507
title: >-
  egress: the TLSV-023 filter misses the ISO SHA-1-with-RSA and DSA-with-SHA-1
  OIDs
status: To Do
assignee: []
created_date: '2026-12-05 16:17'
labels:
  - egress
dependencies: []
ordinal: 505000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found in TASK-504: weakSignatures in go/egress/web.go lacks 1.3.14.3.2.29 (sha1WithRSASignature, ISO) and 1.2.840.10040.4.3 (dsa-with-sha1). crypto/x509 refuses both itself, so the gap matters only for paths the macOS or Windows platform verifier returns under SystemCertPool; there a certificate signed with the ISO SHA-1 OID passes the filter.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 weakSignatures names both OIDs; a test through judgePaths refuses a path carrying each
- [ ] #2 rust/ti-tls checked for the same gap
<!-- AC:END -->
