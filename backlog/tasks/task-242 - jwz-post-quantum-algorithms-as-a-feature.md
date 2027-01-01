---
id: TASK-242
title: 'jwz: ML-DSA signatures (RFC 9964) as a feature'
status: To Do
assignee: []
created_date: '2026-11-07T10:52:00Z'
updated_date: '2027-01-01T10:37:00Z'
labels:
  - jwz
  - pqc
dependencies: []
references:
  - https://www.rfc-editor.org/rfc/rfc9964
  - rust/jwz/docs/adr/0001-jwz.md
  - >-
    https://gemspec.gematik.de/downloads/gemSpec/gemSpec_Krypt/gemSpec_Krypt_V2.52.0.html
priority: medium
ordinal: 258000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
ML-DSA for JWS in jwz behind a cargo feature that is off by default, for jwz 0.4.0, so that a host opts in and the default build keeps its dependency tree. State on 2027-01-01, from the documents: RFC 9964 (May 2026, Proposed Standard) registers ML-DSA-44, ML-DSA-65 and ML-DSA-87 and the key type AKP for JOSE; jwz reserves these names (TASK-558). An AKP key requires alg and pub, its priv is the 32-byte seed and must match pub (§3, §4, §7.4), the signing context is empty (§5), the thumbprint covers alg, kty and pub (§6), and Appendix A.1 has JOSE examples. Post-quantum encryption is not part of this task: no JOSE document defines it (TASK-559); draft-ietf-jose-hpke-pq-pqt is the one to watch. Backend: RustCrypto ml-dsa 0.1.3 (2026-12-09) has no unsafe of its own, is the only crate new to the workspace, is before 1.0 and not independently audited; with the feature it brings module-lattice, shake, keccak and sponge-cursor into jwz's tree, the last two with unsafe that rust/docs/unsafe-exceptions.md approves for ti-asl-client only. Other crates that implement RFC 9964 keep it optional too (ADR 0001, Alternatives on 2027-01-01). gemSpec_Krypt 2.52.0 (2026-12-08) does not mention ML-DSA; its informative chapter 8 sees no need to change authentication now and migrates encryption first, so no TI interface uses ML-DSA and ti-jwz stays without it. BSI TR-02102 has not been read for this. Token size: an ML-DSA-44 signature is 2420 bytes, ML-DSA-65 3309, ML-DSA-87 4627. Open for the maintainer: approval of the dependency ml-dsa, which parameter sets (all three, or ML-DSA-44 alone), and the feature's name (ml-dsa or post-quantum).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 a decision, recorded in ADR 0001, on the parameter sets, the feature name and the backend dependency, agreed with the maintainer, with what BSI TR-02102 says about ML-DSA
- [ ] #2 a backend trait for ML-DSA in jwz::crypto with its asynchronous form, so that an HSM or WebCrypto can sign without the RustCrypto backend
- [ ] #3 AKP keys are read, written and thumbprinted as RFC 9964 §3, §4 and §6 say, a key without alg or with a priv that does not match pub is refused, and the key parser has fuzz coverage
- [ ] #4 with the feature, a JWS is signed and verified with the chosen parameter sets through the key traits, with the examples of RFC 9964 Appendix A.1 as known-answer tests and a traceability entry per requirement
- [ ] #5 without the feature the names stay reserved, and the default build and its dependency tree are unchanged
- [ ] #6 no shipped profile accepts ML-DSA unless it is added explicitly, and ti-jwz does not offer it
- [ ] #7 the feature builds for wasm32-unknown-unknown and its tests run there; just unsafe-free and cargo vet pass with the exceptions extended to jwz
- [ ] #8 the release notes of jwz 0.4.0 describe the feature
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Postponed by the maintainer on 2026-11-17; taken up again on 2027-01-01 for jwz 0.4.0, on the branch feat/pqc together with TASK-558 and TASK-559, one pull request for all three.
<!-- SECTION:NOTES:END -->
