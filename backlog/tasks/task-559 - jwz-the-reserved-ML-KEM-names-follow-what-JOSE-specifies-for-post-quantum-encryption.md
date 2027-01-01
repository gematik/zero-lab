---
id: TASK-559
title: >-
  jwz: the reserved ML-KEM names follow what JOSE specifies for post-quantum
  encryption
status: To Do
assignee: []
created_date: '2027-01-01T08:26:00Z'
labels:
  - jwz
  - spec
dependencies: []
references:
  - https://www.ietf.org/archive/id/draft-ietf-jose-pqc-kem-06.html
  - rust/jwz/src/jwa/names.rs
  - rust/jwz/docs/adr/0001-jwz.md
priority: low
ordinal: 556000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
jwz reserves ML-KEM-512, ML-KEM-768 and ML-KEM-1024 as JWE alg values (rust/jwz/src/jwa/names.rs) and ADR 0001 states it (rust/jwz/docs/adr/0001-jwz.md, Post-quantum names are reserved). They came from draft-ietf-jose-pqc-kem. According to the IETF 126 JOSE minutes the working group removed the JOSE parts from that draft and handed it to COSE; revision 06 is titled PQ KEMs for COSE. Post-quantum encryption for JWE is expected through HPKE (draft-ietf-jose-hpke-encrypt); that part comes from a secondary source and is not checked against the drafts. If no JOSE document registers these names, jwz reserves names nobody will send. The task is to check the current drafts and decide: remove the three names, or keep them with a stated reason, and record what JOSE plans instead.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 the state of draft-ietf-jose-pqc-kem and of the HPKE drafts for JOSE is recorded from the documents themselves, with their revisions
- [ ] #2 the ML-KEM names are removed from jwz, or kept with the document that registers them cited next to them
- [ ] #3 ADR 0001 says what jwz reserves for post-quantum encryption and why
<!-- AC:END -->
