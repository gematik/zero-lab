---
id: TASK-508
title: >-
  go/hcsl: gematik's Hash based Certificate Status List (gemF_HCSL 1.0.0) as a
  module
status: Done
assignee: []
created_date: '2026-12-05 19:55'
updated_date: '2026-12-12 08:07'
labels: []
dependencies: []
ordinal: 506000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
zeta-authserver-go/hcsl and its copy in zeta-pep-proxy-go/hcsl are the format alone, standard library only, without I/O: the negative list (hnl1) with header, body, both signatures and the root over neighbours, the delta, parse with a fuzz target, names of the files. gemF_HCSL is no part of gemSpec_ZETA, so it belongs here (the split of 2026-12-04). To do when lifted: the positive list (hpl1), the CBOR documents (certificates, configuration) if a user needs them, a registry of the requirements A_28695 to A_28947, and both servers import it in place of their copies.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The module passes the tests both copies have, and a registry lists gemF_HCSL's requirements with what is not kept
- [x] #2 zeta-authserver-go and zeta-pep-proxy-go import it and drop their copies
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-06: zeta-authserver-go and zeta-pep-proxy-go wait for this for 3.0.0-alpha.2. Source: zeta-authserver-go/hcsl (copied into zeta-pep-proxy-go/hcsl); consumers: authserver TASK-280, proxy TASK-42.

2026-12-11: AC1 built on branch feat/go-hcsl; AC2 is done in zeta-authserver and zeta-pep-proxy by their own sessions.

2026-12-11: go/hcsl merged (unreleased): 10 of 36 gemF_HCSL requirements kept, 26 with reasons in go/hcsl/TRACEABILITY.md; 20 requirement tests, TestTraceability, FuzzParse and FuzzApply; coverage 98.9 %. Contains is true on what is no list (fail closed, A_28958). go/Justfile gains just fuzz. Verified: just check (only TASK-522 in zaddy), just fuzz 5 over 82 targets. AC2 waits for a tag of go/hcsl and the two ZETA sessions.

AC2 met on 2026-12-12: zeta-authserver and zeta-pep-proxy import go/hcsl v0.1.0 (go.mod and conformance/go.mod) and hold no copy of their own.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
go/hcsl v0.1.0 is gemF_HCSL 1.0.0 as a module: the negative list hnl1 (New, Sign, Parse, Verify, Contains, failing closed), the delta (Delta, Apply), a traceability table of all 36 requirements, fuzz targets FuzzParse and FuzzApply, and just fuzz in go/. zeta-authserver and zeta-pep-proxy use it in place of their copies.
<!-- SECTION:FINAL_SUMMARY:END -->
