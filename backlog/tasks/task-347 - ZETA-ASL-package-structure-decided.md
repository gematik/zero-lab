---
id: TASK-347
title: 'ZETA/ASL: package structure decided'
status: Done
assignee: []
created_date: '2026-11-16T18:21:00Z'
updated_date: '2026-12-05 06:39'
labels: []
dependencies: []
documentation:
  - >-
    backlog/docs/doc-8 -
    Review-gematik-libasl-ngx_pep-against-go-epa-vau-input-for-ZETA-ASL.md
ordinal: 362000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
decision-18: ASL is built in zero-lab, later. Before that, decide where it lives: (a) a profile beside VAU in go/epa/vau, as the spike did; (b) a protocol package both VAU and ASL use (handshake, channel, messages per profile), with go/epa and a ZETA client/server as consumers; (c) an own module go/asl. Inputs: the spike branch spike/asl-stdlib and doc-5, consumers (zeta-pdp-go as server/PEP, a ZETA client), the dependency rules (decision-13: format deps in hosts).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A backlog decision names the structure and the consumers, and the ASL implementation task is created from it
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-11-30: doc-8 reviews gematik's libasl (ngx_pep 2.0.2) against go/epa/vau and is a further input. For the structure: libasl's defects (a peer's wrong length panics, RNG state copied by fork, no ML-KEM key check, trust left to a callback, lenient CBOR) speak against binding to it; an ASL server needs the handshake as a unit without the HTTP client, which go/epa/vau does not offer today (options b and c give that, a does not). The list 'What the ASL implementation takes from this' in doc-8 goes into the implementation task.

2026-12-05: decided by the maintainer: go/asl, a module of its own; ePA's profile stays in go/epa where possible; the ePA migration later (TASK-501). decision-26.

2026-12-05: amended: Go is the server, Rust the client; TASK-501 merged into TASK-456 (decision-26).
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
decision-26: ZETA/ASL lives in its own module go/asl, its protocol core taking a profile; ePA's VAU profile stays in go/epa and moves onto that core later (TASK-501). TASK-456 implements go/asl.
<!-- SECTION:FINAL_SUMMARY:END -->
