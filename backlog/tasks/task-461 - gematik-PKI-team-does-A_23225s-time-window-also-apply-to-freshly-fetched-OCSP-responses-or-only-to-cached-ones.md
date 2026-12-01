---
id: TASK-461
title: >-
  gematik PKI team: does A_23225's time window also apply to freshly fetched
  OCSP responses, or only to cached ones?
status: To Do
assignee: []
created_date: '2026-11-30 09:27'
labels:
  - ti-pki
  - spec
dependencies: []
references:
  - >-
    https://gemspec.gematik.de/docs/gemSpec/gemSpec_PKI/gemSpec_PKI_V2.28.0/#A_23225
  - >-
    https://gemspec.gematik.de/docs/gemSpec/gemSpec_PKI/gemSpec_PKI_V2.28.0/#GS-A_5215
priority: high
type: external
ordinal: 464000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
A_23225 (gemSpec_PKI V2.28.0) is titled as local caching. Point 4 says that in TUC_PKI_006 the OCSP-Graceperiod is ignored, point 2 governs temporal validity and the consistency check of step 6 (GS-A_5215, 37.5 s) is not done. Read literally, a freshly fetched nonQES response up to one hour old is valid; read in context, only a cached response may be reused up to D, while a fresh one is still checked under GS-A_5215. The maintainer clarifies it with gematik's PKI team (2026-11-30). TASK-460 waits for the answer.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 gematik's PKI team answered which reading applies, the answer is recorded here with date and source
<!-- AC:END -->
