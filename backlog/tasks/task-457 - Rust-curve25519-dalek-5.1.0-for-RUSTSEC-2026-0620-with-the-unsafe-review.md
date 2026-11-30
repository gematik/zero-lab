---
id: TASK-457
title: 'Rust: curve25519-dalek 5.1.0 for RUSTSEC-2026-0620, with the unsafe review'
status: In Progress
assignee: []
created_date: '2026-11-30T21:01:00Z'
updated_date: '2026-11-30T21:01:00Z'
labels:
  - rust
  - security
  - dependencies
dependencies: []
priority: high
ordinal: 465000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
cargo deny refuses curve25519-dalek 5.0.0 since 2026-11-30 (RUSTSEC-2026-0620: the AVX-512 backend, only with --cfg curve25519_dalek_backend="avx512" or target-cpu=native on an AVX-512 target; our builds set neither). It comes through ed25519-dalek 3.0.0 to jwz (EdDSA), ti-cli, ti-client, ti-idpd-client and ti-jwz. rust just check fails at deny on main and every branch until it is bumped. curve25519-dalek is in rust/docs/unsafe-exceptions.md at 5.0.0, so the bump needs the review of its unsafe changes.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 curve25519-dalek 5.1.0 or later in Cargo.lock, cargo deny advisories clean, no ignore added
- [ ] #2 The unsafe changes from 5.0.0 reviewed and unsafe-exceptions.md names the new version
- [ ] #3 rust just check green; whether jwz needs a release is decided and noted
<!-- AC:END -->
