---
id: TASK-499
title: 'jwz: Edwards curves removed (EdDSA, Ed25519, Ed448, OKP keys, X25519/X448)'
status: Done
assignee: []
created_date: '2026-12-04 18:53'
updated_date: '2026-12-04 19:36'
labels:
  - jwz
dependencies: []
priority: medium
ordinal: 498000
---

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 No EdDSA/Ed25519/Ed448 algorithm, no OKP key type and no X25519/X448 name is accepted, produced or listed; a token or JWK naming one is refused as unknown
- [x] #2 ed25519-dalek (and with it curve25519-dalek) is gone from jwz and the workspace; Cargo.lock and the fuzz lockfile follow
- [x] #3 Tests, wycheproof data, fuzz seeds, traceability, VERIFIED stamps, README, guide, ADR and ReleaseNotes no longer carry the curves; just check in rust/ is green
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Done on feat/jwz-no-edwards: registry, JWK model (KeyMaterial::Okp gone), crypto traits (EdDsa, AsyncEdDsa, Backend::eddsa), RustCrypto backend, SoftwareKey, profiles (ED25519, EDDSA; strict version 3, ES256 only), tests reworked (Ed25519-only tests removed, refusal of OKP and the Edwards names tested), wycheproof ed25519 vectors removed, ti-jwz's refusal test rewritten. ed25519-dalek and curve25519-dalek gone from Cargo.toml, both lockfiles, cargo-vet trust entries and the unsafe list. One fuzz seed (jwk/set) keeps an OKP key as a refusal case. jwz-recheck (browser, kani) and traceability regenerated; just check-changed green.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
jwz without Edwards curves: EdDSA, Ed25519, Ed448, OKP keys, X25519 and X448 removed from the registry, JWK model, crypto traits, RustCrypto backend and profiles (strict version 3); ed25519-dalek and curve25519-dalek leave the tree, cargo-vet and the unsafe list. Breaking, in rust/ReleaseNotes.md under jwz. Merged to main.
<!-- SECTION:FINAL_SUMMARY:END -->
