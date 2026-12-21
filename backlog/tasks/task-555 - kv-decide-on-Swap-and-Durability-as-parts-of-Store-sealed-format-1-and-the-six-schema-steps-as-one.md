---
id: TASK-555
title: >-
  kv: decide on Swap and Durability as parts of Store, sealed format 1, and the
  six schema steps as one
status: To Do
assignee: []
created_date: '2026-12-21T07:41:00Z'
labels:
  - kv
  - chore
dependencies: []
priority: low
ordinal: 552000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
backlog/docs/doc-11, findings 6 and 9. (1) Every backend implements Swap; the assertion on Swapper can fail only for a consumer's wrapper, at request time. Durability is optional and a store that does not say counts as durable, so a wrapper over an ephemeral store that forgets it passes a consumer's check of the class. Both in Store make them compile errors. (2) zero-pep-proxy still writes sealed format 1, whose expiry is not sealed (no WithSealedExpiry): with the clock a required argument format 2 is the only one written. (3) The postgres steps 1 to 6 still migrate jsonb values and create indexes a later step drops; one baseline is readable in one place and breaks 'a released step never changes'. (4) The class function has to be given twice, to the backend's WithMark and to WithSealedClass; a mismatch marks every record as other and nothing checks it.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Each is decided and what is decided is a task
<!-- AC:END -->
