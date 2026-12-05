---
id: TASK-456
title: 'Go: ZETA/ASL client and server on the standard library'
status: To Do
assignee: []
created_date: '2026-11-30T20:21:00Z'
updated_date: '2026-12-05 06:33'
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
decision-18: ZETA/ASL (gemSpec_Krypt chapter 7) is implemented in zero-lab, in the package TASK-347 decides. It is the VAU protocol with ML-KEM-768 (FIPS 203) in place of Kyber768 and its own paths, headers and field names; the spike (TASK-339, doc-5, branch spike/asl-stdlib) showed it as a profile beside VAU. doc-9 is the brief: the protocol as libasl and go/epa/vau speak it, requirements R1 to R15 with their tests, interop and what is left out. doc-8 reviews gematik's libasl and lists the defects this implementation must not repeat (a peer's wrong length panics, RNG state copied by fork, no ML-KEM key check, trust left to a callback, lenient CBOR). A server is needed as well as a client, so the handshake becomes a unit without HTTP client, logger or clock, which go/epa/vau does not have today.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A client and a server complete the ASL handshake and exchange records in one process without a listener, and over HTTP through thin adapters (doc-9 R4)
- [ ] #2 No input of a peer panics client or server: the lengths of doc-9 R1 each return the protocol error of A_26924, one test each
- [ ] #3 An ML-KEM key that fails the FIPS 203 check, a point not on P-256 and a crv other than P-256 are refused (R2)
- [ ] #4 Under enforce the handshake is refused before M3 for each check of A_26938, one test per check; a DER and a raw ES256 signature both verify (R5)
- [ ] #5 Concurrent responses of one session never repeat an IV; counters cannot be copied or set by a caller (R6)
- [ ] #6 Handshake secrets are cleared on success and on failure, and no type prints key material (R7)
- [ ] #7 An M3 for an established channel leaves it usable; unfinished handshakes are bounded in size, number and lifetime (R9)
- [ ] #8 Errors to the peer carry only the code and text of A_26924 (R10); a PU server refuses nonPU records and the tracing header (R11); a server without keys does not serve ASL (R12)
- [ ] #9 Every decoder of a peer's bytes has a fuzz target seeded from testdata/libasl (R14)
- [ ] #10 Own client against a libasl server and a libasl client against own server both pass, offline
- [ ] #11 ePA VAU is unchanged on the wire: the tests of go/epa pass and a live ePA connect passes
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-02: blocked on the package decision of TASK-347 (decision-18: ASL later).

2026-12-05: unblocked by decision-26 (TASK-347): the module is go/asl, standard library plus the strict CBOR of go/epa/vau's codec, nothing of go/epa; its protocol core takes a profile so that ePA's VAU can move onto it later (TASK-501). #11 holds as long as go/epa is not touched.
<!-- SECTION:NOTES:END -->
