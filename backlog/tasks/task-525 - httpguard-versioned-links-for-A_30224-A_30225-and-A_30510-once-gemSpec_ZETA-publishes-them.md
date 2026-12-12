---
id: TASK-525
title: >-
  httpguard: versioned links for A_30224, A_30225 and A_30510 once gemSpec_ZETA
  publishes them
status: To Do
assignee: []
created_date: '2026-12-12 08:07'
labels:
  - httpguard
  - spec
dependencies: []
priority: low
ordinal: 523000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
go/httpguard cites A_30224, A_30225 and A_30510 (ratelimit.go, ratelimit_test.go, README.md) before the gemSpec_ZETA release that has them, expected the week of 2026-12-14; the README links to gemspec's search. When it is out: check the IDs and their text against it, adjust a suffix if one changed, and replace the links with versioned permalinks.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The three IDs are checked against the published gemSpec_ZETA, with its version
- [ ] #2 README.md links to the versioned permalinks
<!-- AC:END -->
