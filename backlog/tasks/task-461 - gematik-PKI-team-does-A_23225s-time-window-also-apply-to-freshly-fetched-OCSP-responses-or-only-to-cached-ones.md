---
id: TASK-461
title: >-
  gematik PKI team: does A_23225's time window also apply to freshly fetched
  OCSP responses, or only to cached ones?
status: Done
assignee: []
created_date: '2026-11-30 09:27'
updated_date: '2026-12-04 08:56'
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
- [x] #1 gematik's PKI team answered which reading applies, the answer is recorded here with date and source
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Answer of gematik's PKI team, 2026-12-04, passed on by the maintainer:
- a) How old a response may be when it is fetched: clients under A_23225 should accept responses up to one hour old. History given: gemSpec_PKI first had no caching at the responder, so every fetched response had to be fresh, checked by GS-A_5215 with 37.5 s for latency and clock differences; responder caching came later, and from then on clients could get responses up to an hour old.
- b) How long a client caches before it asks again: not settled ('depends on the client'); the team's reading: GS-A_4685-01 lets the responder (TSL-Dienst, gematik Root-CA, TSP-X.509 nonQES) cache an answer for at most 30 s, so a client normally gets a response at most about 30 s old and then reuses it for about an hour (A_23225 1. to 3.), asking for the same certificate at most once an hour.
- Both parts agree with the literal reading of A_23225 2. and 4.: temporal validity is s - D <= producedAt <= s + 5 min for every response, fetched or cached, and the step 6 consistency check of TUC_PKI_006 (GS-A_5215) is not done for nonQES OCSP responses. The team states it with reservation ('oder ich habe irgendwas noch nicht richtig verstanden').
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Answered by gematik's PKI team on 2026-12-04: clients under A_23225 accept OCSP responses up to one hour old, fetched or cached (s - D <= producedAt <= s + 5 min, no GS-A_5215 consistency check for nonQES); responders cache at most 30 s (GS-A_4685-01). TASK-460 builds on it.
<!-- SECTION:FINAL_SUMMARY:END -->
