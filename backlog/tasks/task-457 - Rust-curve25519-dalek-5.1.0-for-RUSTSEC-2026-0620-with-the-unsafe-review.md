---
id: TASK-457
title: 'Rust: curve25519-dalek 5.1.0 for RUSTSEC-2026-0620, with the unsafe review'
status: Done
assignee: []
created_date: '2026-11-30T21:01:00Z'
updated_date: '2026-12-01T05:45:00Z'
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
- [x] #1 curve25519-dalek 5.1.0 or later in Cargo.lock, cargo deny advisories clean, no ignore added
- [x] #2 The unsafe changes from 5.0.0 reviewed and unsafe-exceptions.md names the new version
- [x] #3 rust just check green; whether jwz needs a release is decided and noted
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
On fix/curve25519-dalek-5.1: Cargo.lock and the fuzz lock files of jwz, ti-cli and ti-idpd-client take curve25519-dalek 5.1.0, nothing else (a general cargo update was tried and taken back at the maintainer's decision: it needs new cargo vet trusts for six crates whose publisher changed and 29 exemption bumps; that is TASK-459). unsafe 5.0.0 to 5.1.0: no unsafe added or removed (38 both), one more unsafe_target_feature_specialize use in the new vector vartime_triple_base, the same pattern as straus and vartime_double_base; the IFMA fix is arithmetic (negate_lazy's bias from p_times(32)). unsafe-exceptions.md names 5.1.0. cargo vet: 5.1.0 is published by rozbb, already trusted; imports.lock records it. deny advisories clean. jwz needs no release: a published crate carries no lock file and ed25519-dalek takes ^5. ti 0.6.4 is not affected (the backend needs a cfg ti never sets); 5.1.0 ships with the next ti release.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
curve25519-dalek 5.0.0 -> 5.1.0 in the rust workspace and the jwz, ti-cli and ti-idpd-client fuzz lockfiles for RUSTSEC-2026-0620. Unsafe review of 5.1.0: no unsafe blocks added or removed, one more unsafe_target_feature_specialize use (vartime_triple_base), the IFMA arithmetic fix; unsafe-exceptions.md row on 5.1.0. cargo vet passes with the rozbb publisher trust; full rust just check green. ti never enables the AVX-512 backend, so released ti-cli 0.6.4 is not affected.
<!-- SECTION:FINAL_SUMMARY:END -->
