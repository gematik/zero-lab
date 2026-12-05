---
id: TASK-501
title: 'epa: VAU on go/asl''s protocol core, with ePA''s profile in go/epa'
status: To Do
assignee: []
created_date: '2026-12-05 06:33'
updated_date: '2026-12-05 06:39'
labels: []
dependencies: []
priority: low
ordinal: 500000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
decision-26: ZETA/ASL lives in go/asl, written so that its protocol core takes a profile; ePA's VAU profile stays in go/epa. Once go/asl exists (TASK-456), go/epa/vau moves onto that core with its profile (Kyber768, ePA's paths, headers and field names) in go/epa, and the duplicate protocol core in go/epa/vau goes. Later, by the maintainer's word.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 go/epa/vau speaks VAU through go/asl's core with its profile in go/epa; the duplicate core is removed
- [ ] #2 ePA VAU is unchanged on the wire: the tests of go/epa pass and a live ePA connect passes
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-05: merged into TASK-456 by the maintainer (its ACs #14, #15).
<!-- SECTION:NOTES:END -->
