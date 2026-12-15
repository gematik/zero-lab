---
id: TASK-535
title: 'Go: remove go/pdp'
status: To Do
assignee: []
created_date: '2026-12-13T13:57:00Z'
updated_date: '2026-12-13T13:57:00Z'
labels:
  - go
  - pdp
  - chore
dependencies:
  - TASK-534
  - TASK-536
references:
  - docs/principles.md
  - AGENTS.md
priority: medium
type: chore
ordinal: 533000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The maintainer decided on 2026-12-13 to remove go/pdp for good. It has been frozen since zeta-authserver replaced it (2026-11-15) and was left out of the last releases, but every change of a shared module still has to be carried into it: its requirements, its settings (TASK-531) and its documents. No other module imports it. What refers to it: the Justfile (pdp-e2e-serve, pdp-e2e, pdp-e2e-hitl, the image recipes, _UNGATE), go.work, AGENTS.md, README.md, docs/design/servers.md, go/docs/design.md, development.md and e2e.md, go/zaddy/test.py, and the PDP backend of zero-pep-proxy with its e2e setup, which goes first in the task for the proxy. Published tags and images stay: a Go version cannot be taken back from the module proxy.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 go/pdp is gone, with its recipes, its image, its go.work entry and its row in AGENTS.md
- [ ] #2 Before it goes, what only go/pdp holds (tests, documents, findings) is checked for what a library here or zeta-authserver still needs; the result is in the notes
- [ ] #3 No document, recipe or test in the repository refers to go/pdp or zero-pdp as something that exists; rules that used it as their example have another
- [ ] #4 The other modules' dependencies, gated suites and documents no longer name it, and just check in go/ passes
- [ ] #5 The release notes say that go/pdp ended, with its last version and its successor
<!-- AC:END -->
