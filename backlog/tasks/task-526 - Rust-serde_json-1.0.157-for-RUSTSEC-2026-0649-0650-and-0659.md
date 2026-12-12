---
id: TASK-526
title: 'Rust: serde_json 1.0.157 for RUSTSEC-2026-0649, -0650 and -0659'
status: Done
assignee: []
created_date: '2026-12-12 08:20'
updated_date: '2026-12-12 08:35'
labels:
  - rust
  - security
  - dependencies
dependencies: []
priority: high
ordinal: 524000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
cargo deny failed on main from 2026-12-12: serde_json 1.0.154 has RUSTSEC-2026-0649 (RawValue from a Map skips JSON validation), RUSTSEC-2026-0650 (parsing a Value from untrusted input can overflow the stack) and RUSTSEC-2026-0659 (a bool map key can give a non-UTF-8 error message). Fixed in 1.0.157, a patch release of a dependency already approved. Found while updating ml-kem to 0.3.7 (TASK-509 notes).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Every Cargo.lock of the Rust workspace and its fuzz crates holds serde_json 1.0.157 or later, and the minimum versions in Cargo.toml and jwz/Cargo.toml say 1.0.157
- [x] #2 cargo deny check advisories passes
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
unsafe of serde_json 1.0.157 reviewed against 1.0.154 (docs/unsafe-exceptions.md): the same 16 sites; the one in Value's Display moved into a helper that writes a 128-byte buffer of whole serializer writes, so what it reads as UTF-8 is still only what the serializer emitted. Row version changed, approval date kept. jwz browser stamp regenerated with just jwz-recheck.

Also on 2026-12-12: ecdsa 0.17.0 and serde, serde_core, serde_derive 1.0.229 were yanked (no advisory), so cargo deny failed on them too. Moved to ecdsa 0.17.1 and 1.0.230 in every lockfile and as the workspace minimum; unsafe of all three unchanged against the old versions (serde and serde_core 2 sites, ecdsa none), exception rows updated, approval dates kept.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
serde_json 1.0.154 -> 1.0.157 (RUSTSEC-2026-0649, -0650, -0659), and ecdsa 0.17.0 -> 0.17.1 and serde, serde_core, serde_derive 1.0.229 -> 1.0.230 in place of yanked releases, in every lockfile of the Rust workspace and its fuzz crates, with the workspace minimums raised. The unsafe of serde_json, serde and serde_core reviewed against the approved versions and their rows updated; the jwz browser stamp regenerated. Full just check in rust/ green.
<!-- SECTION:FINAL_SUMMARY:END -->
