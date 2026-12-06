---
id: TASK-520
title: >-
  oidftest: a federation master and sektoral IDP served outside testing.TB, on a
  given address and host name, as a cmd and image
status: To Do
assignee: []
created_date: '2026-12-06 16:09'
labels:
  - oidf
  - oidftest
  - testing
dependencies: []
ordinal: 518000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
go/oidftest v0.1.0 serves its federation master and sektoral IDP only through New(testing.TB) on 127.0.0.1 with httptest's certificate, so every entity id and URL is https://127.0.0.1:<port>. A relying party in a cluster reaching it through go/egress under the web profile refuses that: an IP address is no host name to verify (TLSV-024). (The validity cap TLSV-045 is withdrawn since go/egress v0.3.0, so httptest's long lifetime is no longer the obstacle; a short one still does no harm.) So oidftest cannot run as a pod that an end-to-end test of a relying party logs in through. Asked by a consumer, 2026-12-06: a way to run oidftest without testing.TB on a given listen address and public host name, with a server certificate from a given or generated TEST-ONLY CA for that DNS name, the CA exported so the relying party can be given it; ideally a small cmd that serves it, built as an image.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 oidftest can be started without testing.TB on a given listen address with a given public base URL, every entity id and endpoint under it
- [ ] #2 The server certificate names the host as a DNS name, is issued by a CA the caller gives or one generated at start, and that CA is written out in PEM
- [ ] #3 go/egress under the web profile connects to it with that CA as its roots (a test proves it)
- [ ] #4 A cmd serves the master and the IDP from its environment, with an image, all material marked TEST-ONLY and no private key in the repository
- [ ] #5 Tagged; README, ReleaseNotes and the AGENTS.md row follow
<!-- AC:END -->
