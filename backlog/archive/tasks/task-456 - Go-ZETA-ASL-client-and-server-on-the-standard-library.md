---
id: TASK-456
title: >-
  ZETA/ASL: server in Go (go/asl), client in Rust, ePA's VAU on go/asl's core;
  tested to the limit
status: To Do
assignee: []
created_date: '2026-11-30T20:21:00Z'
updated_date: '2026-12-05 06:53'
labels:
  - go
  - security
  - blocked
dependencies:
  - TASK-347
documentation:
  - backlog/docs/doc-9 - ZETA-ASL-implementation-brief.md
  - >-
    backlog/docs/doc-8 -
    Review-gematik-libasl-ngx_pep-against-go-epa-vau-input-for-ZETA-ASL.md
  - >-
    backlog/docs/doc-5 -
    SPIKE-result-ZETA-ASL-and-ePA-VAU-on-the-Go-standard-library.md
priority: medium
type: feature
ordinal: 464000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
decision-18, decision-26: ZETA/ASL (gemSpec_Krypt chapter 7) is the VAU protocol with ML-KEM-768 (FIPS 203) in place of Kyber768 and its own paths, headers and field names (spike TASK-339, doc-5). doc-9 is the brief (R1 to R15 with their tests, interop, what is left out); doc-8 lists libasl's defects this implementation must not repeat (a peer's wrong length panics, RNG state copied by fork, no ML-KEM key check, trust left to a callback, lenient CBOR).

Split by the maintainer (2026-12-05): Go is the server, Rust the client.
- go/asl: the protocol core with a profile, the server (the handshake as a unit without HTTP client, logger or clock), thin HTTP adapters; a client in Go only as far as tests and go/epa's VAU need it. Standard library plus the strict CBOR of go/epa/vau's codec.
- Rust: the client as a sans-I/O core (the host owns the transport, trust decided in the core), in a crate of its own.
- ePA (formerly TASK-501): go/epa's VAU moves onto go/asl's core with its profile in go/epa, unchanged on the wire, and the duplicate core goes.

Tested to the limit, by the maintainer's word: every requirement in both languages, a shared vector corpus, an offline interop matrix with gematik's libasl in both directions, fuzzing of every decoder in both languages and differentially across them. New Rust dependencies (ML-KEM, HKDF, CBOR) are asked for before they are added.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 go/asl: a client and the server complete the handshake and exchange records in one process without a listener, and over HTTP through thin adapters (doc-9 R4)
- [ ] #2 Rust: the client as a sans-I/O core completes the handshake and exchanges records against go/asl's server, in one process through a test bridge and over HTTP
- [ ] #3 Offline interop matrix, every pair passes: Rust client and go/asl server, Rust client and libasl server, libasl client and go/asl server, go/asl client and libasl server
- [ ] #4 A shared vector corpus under spec/asl (valid transcripts, and one negative case per check) is read by the tests of both languages
- [ ] #5 No input of a peer panics either implementation: each length of doc-9 R1 returns the protocol error of A_26924, one test per length in each language
- [ ] #6 An ML-KEM key that fails the FIPS 203 check, a point not on P-256 and a crv other than P-256 are refused, in each language (R2)
- [ ] #7 Under enforce the handshake is refused before M3 for each check of A_26938, one test per check; a DER and a raw ES256 signature both verify (R5)
- [ ] #8 Concurrent records of one session never repeat an IV; counters cannot be copied or set by a caller, in each language (R6)
- [ ] #9 Handshake secrets are cleared on success and on failure, and no type prints key material, in each language (R7)
- [ ] #10 Server: an M3 for an established channel leaves it usable; unfinished handshakes are bounded in size, number and lifetime (R9)
- [ ] #11 Errors to the peer carry only the code and text of A_26924 (R10); a PU server refuses nonPU records and the tracing header (R11); a server without keys does not serve ASL (R12)
- [ ] #12 Every decoder of a peer's bytes has a fuzz target in its language, seeded from testdata/libasl and spec/asl and run by the workspace's fuzz recipe; a differential target shows the Rust and Go decoders accept and refuse the same inputs (R14)
- [ ] #13 A traceability table per language names the tests of each of R1 to R15 and of each AFO doc-9 names, generated and checked by a test
- [ ] #14 go/epa's VAU runs on go/asl's core with its profile in go/epa, and the duplicate core in go/epa/vau is removed
- [ ] #15 ePA VAU is unchanged on the wire: the tests of go/epa pass and a live ePA connect passes
- [ ] #16 The Rust client's new dependencies are approved by the maintainer before they are added, with their reason recorded
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-02: blocked on the package decision of TASK-347 (decision-18: ASL later).

2026-12-05: unblocked by decision-26 (TASK-347): the module is go/asl, standard library plus the strict CBOR of go/epa/vau's codec, nothing of go/epa; its protocol core takes a profile so that ePA's VAU can move onto it later (TASK-501). #11 holds as long as go/epa is not touched.

2026-12-05: ML-KEM for the Rust client: RustCrypto ml-kem (0.3.4), by the maintainer, in line with the RustCrypto stack already in the tree (p256, aes-gcm, hkdf). libasl uses Cryspen's libcrux-ml-kem 0.0.9 (formally verified, 0.0.x, unsafe SIMD paths) and does not call its validate_public_key; interop is FIPS 203 and shown by the matrix. The Go server uses crypto/mlkem. CBOR in both languages still to be decided.

2026-12-05: stopped by the maintainer: the new zeta-authserver already carries ASL, so zero-lab builds no Go server (go/asl) and does not move go/epa's VAU (formerly TASK-501). What remains is the Rust client, TASK-502. The CBOR spike (fxamacker against an own decoder) was stopped unfinished.
<!-- SECTION:NOTES:END -->
