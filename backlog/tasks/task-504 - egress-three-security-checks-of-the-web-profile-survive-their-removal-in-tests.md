---
id: TASK-504
title: >-
  egress: three security checks of the web profile survive their removal in
  tests
status: To Do
assignee: []
created_date: '2026-12-05 09:22'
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
- [ ] #1 A test named after its requirement fails when the CRL signature check is removed
- [ ] #2 A web corpus case fails when the TLSV-022 keyUsage check is removed
- [ ] #3 A test fails when the TLSV-023 filter on built paths is removed, or the filter is shown unreachable and removed
- [ ] #4 signatureRefusal is covered or removed as unreachable
<!-- AC:END -->
