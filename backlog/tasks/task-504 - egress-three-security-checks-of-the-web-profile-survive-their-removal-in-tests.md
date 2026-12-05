---
id: TASK-504
title: >-
  egress: three security checks of the web profile survive their removal in
  tests
status: Done
assignee: []
created_date: '2026-12-05 09:22'
updated_date: '2026-12-05 16:36'
labels:
  - egress
  - testing
dependencies: []
ordinal: 502000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Mutation checks during TASK-503 showed no test fails when one of these is removed: the CRL signature check (crl.CheckSignatureFrom; the issuer-name comparison catches the root-signed case first), the TLSV-022 keyUsage check (no web corpus case has keyUsage without digitalSignature), and the TLSV-023 weak-signature filter on built paths (web-sha1 is refused earlier by crypto/x509). signatureRefusal has no coverage.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A test named after its requirement fails when the CRL signature check is removed
- [x] #2 A web corpus case fails when the TLSV-022 keyUsage check is removed
- [x] #3 A test fails when the TLSV-023 filter on built paths is removed, or the filter is shown unreachable and removed
- [x] #4 signatureRefusal is covered or removed as unreachable
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Branch worktree-agent-a624e1c7b364ff881 (8c39edcd). AC1: a CRL under the issuer's name with another key; mutation of crl.CheckSignatureFrom fails it. AC2: corpus case web-key-usage-without-digital-signature (key_usage_mismatch); Go and Rust corpus tests fail without the check. AC3: the TLSV-023 filter is reachable (on macOS and Windows SystemCertPool returns the platform verifier's paths); judgePaths split out, TestTLSV023APathThroughAWeakSignatureIsNotTaken. AC4: signatureRefusal reachable, TestTLSV023ALinkWhoseSignatureDoesNotHoldNamesWhy covers its five outcomes, each branch mutated. Rust ti-tls has no counterpart and passes the new case unchanged.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Each of the four checks now has a test that fails without it: a CRL signed under the issuer's name with another key; corpus case web-key-usage-without-digital-signature (Go and Rust); the TLSV-023 filter on built paths (reachable through platform verifiers, judgePaths split out); signatureRefusal with its five outcomes. Nothing removed. just check green in go/ and rust/. Finding: TASK-507.
<!-- SECTION:FINAL_SUMMARY:END -->
