---
id: TASK-471
title: >-
  zero-epa: a record search answers once one provider has the record, without
  waiting for the others
status: To Do
assignee: []
created_date: '2026-12-02 09:14'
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
- [ ] #1 Once a provider reports the record, the record search answers without waiting for the providers that have not answered yet
- [ ] #2 GET /api/proxies/{name}/insurants/{kvnr} lists a provider it did not wait for as skipped, not as an error, and the portal shows it so
- [ ] #3 When no provider has the record, the search still waits for every provider, so that not found is only reported once all were asked
<!-- AC:END -->
