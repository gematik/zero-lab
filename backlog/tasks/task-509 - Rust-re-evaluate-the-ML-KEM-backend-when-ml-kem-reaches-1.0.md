---
id: TASK-509
title: 'Rust: re-evaluate the ML-KEM backend when ml-kem reaches 1.0'
status: To Do
assignee: []
created_date: '2026-12-05 20:22'
updated_date: '2026-12-12 08:20'
labels: []
dependencies: []
priority: low
ordinal: 507000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
ti-asl-client uses RustCrypto ml-kem 0.3.4 (TASK-502): pure Rust, no_std, WebAssembly, but before 1.0; with it come module-lattice, kem, sha3 0.12, shake 0.1, keccak and sponge-cursor (young crates, unsafe exceptions approved 2026-12-05). Alternatives at the time: aws-lc-rs 1.x (C build, no wasm32), libcrux-ml-kem 0.0.x (formally verified, own crypto stack). When ml-kem 1.0 is released, or one of its crates is yanked or changes its unsafe, compare the three again and move or stay; ML-KEM sits behind a few functions in ti-asl-client/src/crypto.rs.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 ml-kem 1.0 (or a trigger above) is evaluated against aws-lc-rs and libcrux-ml-kem under docs/conventions/dependencies.md, with the decision recorded
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-12: ml-kem 0.3.4 -> 0.3.7 with module-lattice 0.2.4 -> 0.2.6, both with no unsafe. 0.3.5 and 0.3.7 close timing leaks on Cortex-M3 and plain RV32I, which are not our targets; 0.3.6 moves to module-lattice's 16-bit NTT. Still no 1.0, nothing yanked, so the re-evaluation stays open.
<!-- SECTION:NOTES:END -->
