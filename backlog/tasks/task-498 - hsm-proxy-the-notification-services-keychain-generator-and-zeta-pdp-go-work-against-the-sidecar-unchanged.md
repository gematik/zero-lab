---
id: TASK-498
title: >-
  hsm-proxy: the notification service's keychain generator and zeta-pdp-go work
  against the sidecar unchanged
status: To Do
assignee: []
created_date: '2026-12-04 18:33'
labels:
  - rust
  - keys
dependencies: []
priority: low
ordinal: 497000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Split from TASK-389 #8 (maintainer 2026-12-04: later). ngx_pep (ossl_hsm, over mTLS and accepted plaintext) and gematik's Java provider (Release 1.0.3, 7 of 7 against the simulator with HSM_PROVISION_IMPORT_DIR) are shown; the two other clients there are are not yet.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The notification service's keychain generator, unchanged, runs against the simulator image and its results are recorded
- [ ] #2 zeta-pdp-go, unchanged, runs against the simulator image and its results are recorded
<!-- AC:END -->
