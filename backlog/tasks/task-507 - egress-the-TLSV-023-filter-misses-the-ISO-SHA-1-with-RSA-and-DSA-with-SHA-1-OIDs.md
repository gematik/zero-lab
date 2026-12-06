---
id: TASK-507
title: >-
  egress: the TLSV-023 filter misses the ISO SHA-1-with-RSA and DSA-with-SHA-1
  OIDs
status: Done
assignee: []
created_date: '2026-12-05 16:17'
updated_date: '2026-12-06 08:30'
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
- [x] #1 weakSignatures names both OIDs; a test through judgePaths refuses a path carrying each
- [x] #2 rust/ti-tls checked for the same gap
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Instead of adding the two OIDs, weakSignature now holds a path certificate to webSignatures (the former statusSignatures: RSA PKCS#1 and PSS, ECDSA, with SHA-256/384/512), so every SHA-1 OID and any unknown algorithm is refused. TestTLSV023APathThroughAWeakSignatureIsNotTaken covers ECDSA-SHA1, ISO SHA-1 with RSA, DSA-SHA1 and an unknown OID; against the old OID list the last three fail. rust/ti-tls already uses an allowlist (WEB_CERTIFICATE_ALGORITHMS), no gap.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
weakSignature replaced by an allowlist (webSignatures: RSA PKCS#1 and PSS, ECDSA with SHA-256/384/512); every SHA-1 OID and unknown algorithms are refused on a web path. TestTLSV023APathThroughAWeakSignatureIsNotTaken covers four algorithms; rust/ti-tls already uses an allowlist. go just check green.
<!-- SECTION:FINAL_SUMMARY:END -->
