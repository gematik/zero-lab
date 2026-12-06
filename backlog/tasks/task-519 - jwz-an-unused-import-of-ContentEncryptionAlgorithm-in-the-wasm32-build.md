---
id: TASK-519
title: 'jwz: an unused import of ContentEncryptionAlgorithm without the jwe feature'
status: To Do
assignee: []
created_date: '2026-12-06 15:45'
updated_date: '2026-12-06 15:45'
labels:
  - jwz
dependencies: []
priority: low
ordinal: 517000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
rust/jwz/src/keys/software.rs:35 imports ContentEncryptionAlgorithm unconditionally; its only uses (SymmetricKey) are behind cfg(feature = jwe). A build without jwe warns: seen in just wasm32 at cargo check -p jwz --target wasm32-unknown-unknown --no-default-features and at -p ti-jwz --all-features. Found 2026-12-06 under TASK-512, not caused by it. just wasm32 does not deny warnings, so just check stays green.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The wasm32 build of jwz has no warning
- [ ] #2 The import is gated on what uses it, or the use moved, without a lint allowed
<!-- AC:END -->
