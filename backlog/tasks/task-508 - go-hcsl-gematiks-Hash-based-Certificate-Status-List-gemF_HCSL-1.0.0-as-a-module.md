---
id: TASK-508
title: >-
  go/hcsl: gematik's Hash based Certificate Status List (gemF_HCSL 1.0.0) as a
  module
status: To Do
assignee: []
created_date: '2026-12-05 19:55'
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
- [ ] #1 The module passes the tests both copies have, and a registry lists gemF_HCSL's requirements with what is not kept
- [ ] #2 zeta-authserver-go and zeta-pep-proxy-go import it and drop their copies
<!-- AC:END -->
