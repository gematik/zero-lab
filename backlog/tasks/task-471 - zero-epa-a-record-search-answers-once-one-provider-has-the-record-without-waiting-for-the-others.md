---
id: TASK-471
title: >-
  zero-epa: a record search answers once one provider has the record, without
  waiting for the others
status: Done
assignee: []
created_date: '2026-12-02 09:14'
updated_date: '2026-12-02 20:51'
labels:
  - epa
  - go
dependencies: []
priority: medium
type: enhancement
ordinal: 473000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
A KVNR's record lives at exactly one Aktensystem. HandleInsurantInfo (GET /api/proxies/{name}/insurants/{kvnr}) and findRecordProvider (before forwarding and entitling) ask all providers in parallel but collect every answer before answering: when provider 1 has the record and provider 3 cannot be reached, the caller waits for provider 3's timeout (observed: 10 s, 3 s with connect_timeout, TASK-470) although the answer was known after the first provider.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Once a provider reports the record, the record search answers without waiting for the providers that have not answered yet
- [x] #2 GET /api/proxies/{name}/insurants/{kvnr} lists a provider it did not wait for as skipped, not as an error, and the portal shows it so
- [x] #3 When no provider has the record, the search still waits for every provider, so that not found is only reported once all were asked
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Both search paths stop collecting once a provider reports the record; the goroutines still out finish into the buffered channel, and a session they open stays in the session manager. GetSession and GetRecordStatus take no context, so the calls still out are not cancelled, only no longer waited for; cancelling them would need a context through the session manager.

InsurantProviderStatus.Skipped (json skipped) marks a provider not waited for; the portal renders it as "nicht abgewartet".

Verified: the three TestTask471 tests; without the early return the two found-cases fail after 2 s; `just check-changed` in go/ green.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Merged via PR #100 (973d2121) and released in go/epa v0.30.0: a record search answers once one provider has the record; providers not waited for are listed as skipped.
<!-- SECTION:FINAL_SUMMARY:END -->
