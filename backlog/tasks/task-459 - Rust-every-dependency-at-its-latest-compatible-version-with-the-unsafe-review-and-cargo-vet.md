---
id: TASK-459
title: >-
  Rust: every dependency at its latest compatible version, with the unsafe
  review and cargo vet
status: Done
assignee: []
created_date: '2026-11-30T21:21:00Z'
updated_date: '2026-12-03 07:48'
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
- [x] #1 cargo update in the workspace and every fuzz lock file; no new crate without the maintainer's approval
- [x] #2 The unsafe of every changed core crate reviewed, unsafe-exceptions.md follows, just unsafe-free green
- [x] #3 cargo vet green, each new trust or exemption decided by the maintainer and noted; rust just check green
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
cargo update in the workspace and the eight fuzz lock files: 54 crates moved, bitflags 1 and defmt dropped, windows-sys/windows-link 0.101 added as a second version (Windows only, ti-cli through clap's anstyle). unsafe of the eleven changed core crates reviewed against the approved versions: aes (rename, #[inline]), const-oid, der, elliptic-curve, serde_json (no unsafe touched), inout 0.2.6 (pointer casts as ptr::cast/from_mut; the padded buffer now checks out_len against blocks plus tail before building pointers), itoa (get_unchecked_mut within the sized buffer), rustls-pki-types (from_utf8_unchecked of a str minus one trailing ASCII dot), sha2 0.11.3 (SIMD loads of exact-width slices, const-asserted round constants), unicode-ident (one leaf table with offsets, build time only), zeroize 1.9.2 (fill plus asm barrier, volatile fallback); unsafe-exceptions.md raised, just unsafe-free green. cargo vet: imports regenerated; per-crate trusts, maintainer 2026-12-03: dtolnay (anyhow, itoa, syn, thiserror, thiserror-impl, unicode-ident), ctz (rustls-pki-types, webpki-root-certs), github:RustCrypto/utils (zeroize, inout), github:RustCrypto/formats (const-oid), djc (rustls), cpu (rustls-webpki), github:rust-lang/cc-rs (find-msvc-tools); 29 exemptions raised (hashbrown among them, as 0.17.2 came by trusted publishing, not rust-lang-owner), two new for windows 0.101. just check green.
<!-- SECTION:FINAL_SUMMARY:END -->
