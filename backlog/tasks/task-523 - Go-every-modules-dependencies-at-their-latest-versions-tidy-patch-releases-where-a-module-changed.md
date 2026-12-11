---
id: TASK-523
title: >-
  Go: every module's dependencies at their latest versions, tidy, patch releases
  where a module changed
status: To Do
assignee: []
created_date: '2026-12-11 15:54'
labels:
  - go
  - dependencies
dependencies: []
ordinal: 521000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Maintainer, 2026-12-11: update all Go modules to the latest dependencies, tidy all, release patches when necessary. Toolchain is go1.27.5 since TASK-521. go-jose v3 in zaddy stays until Caddy moves (TASK-522).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 just upgrade and just tidy leave every module at its latest compatible dependencies; a module new to a graph is reported to the maintainer
- [ ] #2 just check green but for TASK-522's known go-jose v3 finding in zaddy
- [ ] #3 Each module that changed since its tag is tagged with a patch release, gated suites run or waived, ReleaseNotes and AGENTS.md follow
<!-- AC:END -->
