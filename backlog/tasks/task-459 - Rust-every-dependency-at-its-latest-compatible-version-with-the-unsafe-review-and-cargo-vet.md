---
id: TASK-459
title: >-
  Rust: every dependency at its latest compatible version, with the unsafe
  review and cargo vet
status: To Do
assignee: []
created_date: '2026-11-30T21:21:00Z'
labels:
  - rust
  - dependencies
dependencies: []
ordinal: 467000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Tried with TASK-457 (2026-11-30) and taken back: cargo update moves 47 crates (bitflags 1 and defmt drop out, nothing new). The unsafe of the twelve core crates that changed was reviewed then (aes rename; itoa get_unchecked_mut inside the sized buffer; rustls-pki-types from_utf8_unchecked minus a trailing dot; inout bounds before pointers; zeroize fill plus asm barrier; sha2 53 to 40 unsafe, SIMD loads of exact-width slices, const-asserted constants; no unsafe change in const-oid, der, elliptic-curve, serde_json, unicode-ident) and needs redoing for the versions current then. cargo vet then needs: cargo vet regenerate imports (drops 14 exemptions now covered or unused); new trusts because the publisher changed: const-oid (github:RustCrypto/formats), inout and zeroize (github:RustCrypto/utils), rustls-pki-types and webpki-root-certs (ctz), rustls-webpki (cpu), each a publisher the project already trusts for a sibling crate; and the version of 29 exemptions raised (anyhow, bytes, clap*, combine, find-msvc-tools, h2, hashbrown, hyper, itoa, jiff*, log, pin-project*, schannel, syn, thiserror*, unicode-ident, ureq, uuid, walkdir). The fuzz lock files follow. jiff 1.0 is TASK-458.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 cargo update in the workspace and every fuzz lock file; no new crate without the maintainer's approval
- [ ] #2 The unsafe of every changed core crate reviewed, unsafe-exceptions.md follows, just unsafe-free green
- [ ] #3 cargo vet green, each new trust or exemption decided by the maintainer and noted; rust just check green
<!-- AC:END -->
