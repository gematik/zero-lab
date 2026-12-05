---
id: TASK-502
title: 'Rust: ZETA/ASL client, a sans-I/O core, tested to the limit'
status: In Progress
assignee: []
created_date: '2026-12-05 06:53'
updated_date: '2026-12-05 16:16'
labels: []
dependencies: []
priority: medium
ordinal: 500000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
decision-18, decision-26 (amended 2026-12-05): the new zeta-authserver serves ZETA/ASL (gemSpec_Krypt chapter 7), so zero-lab builds only the client, in Rust: a sans-I/O core in a crate of its own; the host owns the transport, trust is decided in the core. ASL is the VAU protocol with ML-KEM-768 (FIPS 203) and its own paths, headers and field names (spike TASK-339, doc-5). doc-9 is the brief (R1 to R15, interop); doc-8 lists libasl's defects not to repeat (a peer's wrong length panics, RNG state copied by fork, no ML-KEM key check, trust left to a callback, lenient CBOR). go/epa/vau (Go, ePA VAU) is the reference for the protocol's shape and its hostile tests.

ML-KEM: RustCrypto ml-kem (maintainer, 2026-12-05), beside p256, aes-gcm and hkdf already in the tree. CBOR: to be decided with the maintainer before code (own strict subset decoder, or a crate); no lenient decoder. Tested to the limit, by the maintainer's word.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The client completes the handshake and exchanges records against libasl's server and against the new zeta-authserver, offline in tests and over HTTP through a thin host adapter
- [ ] #2 No input of a peer panics the client: each length of doc-9 R1 returns the protocol error of A_26924, one test per length
- [ ] #3 An ML-KEM key that fails the FIPS 203 check, a point not on P-256 and a crv other than P-256 are refused (R2)
- [ ] #4 Under enforce the handshake is refused before M3 for each check of A_26938, one test per check; a DER and a raw ES256 signature both verify (R5)
- [ ] #5 Concurrent records of one session never repeat an IV; counters cannot be copied or set by a caller (R6)
- [ ] #6 Handshake secrets are cleared on success and on failure, and no type prints key material (R7)
- [ ] #7 CBOR is decoded strictly (duplicate keys, tags, non-shortest forms, indefinite lengths, trailing bytes and wrong lengths refused), by a decoder the maintainer approved
- [ ] #8 Every decoder of a peer's bytes has a fuzz target seeded from go/epa/vau/testdata/libasl, run by the workspace's fuzz recipe (R14)
- [ ] #9 A traceability table names the tests of each requirement of doc-9 and each AFO it names, generated and checked by a test
- [ ] #10 New dependencies are approved by the maintainer before they are added, with their reason recorded
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Maintainer, 2026-12-05: CBOR through our own strict decoder, no crate. Only the ASL message shapes: definite lengths, canonical encoding, no duplicate keys, length limits, no unsafe, no dependency; a fuzz target per decoder entry point. ML-KEM stays RustCrypto ml-kem (the only dependency left to approve).
<!-- SECTION:NOTES:END -->
