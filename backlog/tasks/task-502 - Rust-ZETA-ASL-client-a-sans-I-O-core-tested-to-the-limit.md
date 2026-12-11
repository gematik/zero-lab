---
id: TASK-502
title: 'Rust: ZETA/ASL client, a sans-I/O core, tested to the limit'
status: Done
assignee: []
created_date: '2026-12-05 06:53'
updated_date: '2026-12-11 17:54'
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
- [x] #1 No input of a peer panics the client: each length of doc-9 R1 returns the protocol error of A_26924, one test per length
- [x] #2 An ML-KEM key that fails the FIPS 203 check, a point not on P-256 and a crv other than P-256 are refused (R2)
- [x] #3 Under enforce the handshake is refused before M3 for each check of A_26938, one test per check; a DER and a raw ES256 signature both verify (R5)
- [x] #4 Concurrent records of one session never repeat an IV; counters cannot be copied or set by a caller (R6)
- [x] #5 Handshake secrets are cleared on success and on failure, and no type prints key material (R7)
- [x] #6 CBOR is decoded strictly (duplicate keys, tags, non-shortest forms, indefinite lengths, trailing bytes and wrong lengths refused), by a decoder the maintainer approved
- [x] #7 Every decoder of a peer's bytes has a fuzz target seeded from go/epa/vau/testdata/libasl, run by the workspace's fuzz recipe (R14)
- [x] #8 A traceability table names the tests of each requirement of doc-9 and each AFO it names, generated and checked by a test
- [x] #9 New dependencies are approved by the maintainer before they are added, with their reason recorded
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Maintainer, 2026-12-05: CBOR through our own strict decoder, no crate. Only the ASL message shapes: definite lengths, canonical encoding, no duplicate keys, length limits, no unsafe, no dependency; a fuzz target per decoder entry point. ML-KEM stays RustCrypto ml-kem (the only dependency left to approve).

2026-12-05: the client runs against gematik's libasl as the server over HTTP: rust/ti-asl-client/interop/libasl-server (libasl's initiate_handshake, finish_handshake and record functions behind a plain HTTP/1.1 listener, ngx_pep's paths), started by just asl-libasl with a signer made by openssl; handshake, CertData fetch and three records pass. AC1 still lacks a run against the zeta-authserver (just asl-zeta, needs its URL).

2026-12-05: against vsdm-ref.tk.de (ZETA Guard, zeta-api-version 1.3.4): token and DPoP key from a ZETA SDK store (just asl-zeta <storage>), the guard's routing cookie kept; handshake M1-M4, CertData, signature in DER and three records pass; the PEP answers each inner request (PoPPMissing, no PoPP token in the store). Without the cookie M3 or a record lands on another replica: 500, code 102. AC1 met.

2026-12-05, maintainer: AC1 (interop against libasl's server and the zeta-authserver) waived; live interop will be tested differently. The vsdm-ref test code (DPoP, routing cookie, commit 9168db83) is removed; just asl-libasl and its harness stay.

2026-12-05, maintainer: the libasl harness (just asl-libasl, commit 9c57725f) is removed too; the branch keeps the crate and the traceability change.

2026-12-05, maintainer: keccak 0.2.2 (ARMv8 SHA-3 intrinsics, aarch64 only) and sponge-cursor 0.1.0 approved as unsafe exceptions; ml-kem's other new crates (module-lattice, kem, sha3, shake) have no unsafe. Reason: FIPS 203 is built on SHA-3 and SHAKE; there is no ML-KEM without Keccak.

2026-12-06: merged to main with the review's findings (e78392db); AC7 open: the fuzz recipe has not run (cargo-fuzz not installed).

2026-12-11: cargo-fuzz 0.13.2 installed; just fuzz-ti-asl-client 60 ran all seven targets (message2, message4, signed_public_keys, public_keys, cert_data, error_message, record_header) from libasl's messages and the seeds, 1.09 to 1.69 million runs each, no crash.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
ti-asl-client: the ZETA/ASL client as a sans-I/O Rust core with ML-KEM-768, a strict CBOR decoder of its own, hostile tests per doc-9 requirement and a generated traceability table; every decoder of a peer's bytes fuzzed from libasl's messages. Live interop (AC1) waived by the maintainer.
<!-- SECTION:FINAL_SUMMARY:END -->
