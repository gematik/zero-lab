---
id: TASK-535
title: 'Go: remove go/pdp'
status: Done
assignee: []
created_date: '2026-12-13T13:57:00Z'
updated_date: '2026-12-17T09:45:00Z'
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
- [x] #1 go/pdp is gone, with its recipes, its image, its go.work entry and its row in AGENTS.md
- [x] #2 Before it goes, what only go/pdp holds (tests, documents, findings) is checked for what a library here or zeta-authserver still needs; the result is in the notes
- [x] #3 No document, recipe or test in the repository refers to go/pdp or zero-pdp as something that exists; rules that used it as their example have another
- [x] #4 The other modules' dependencies, gated suites and documents no longer name it, and just check in go/ passes
- [x] #5 The release notes say that go/pdp ended, with its last version and its successor
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-17: built on chore/remove-pdp, before TASK-536 and not after it: nothing imports go/pdp, the PDP backend of zero-pep-proxy neither; only its e2e setup built the image. That setup went with it; the backend, its unit tests and its two documents stay for TASK-536, the documents with a note.
What only go/pdp held (criterion 2): the flows of an authorization server, which zeta-authserver has with tests of its own. The rules for DPoP, nonces, replays and secrets are tested in the libraries here (dpop, nonce, pep, kv, zaddy, pep/proxy). mockidp, a mock provider for plain OpenID Connect (authzserver/mockidp in go/pdp/v0.24.0), has no counterpart here: oidftest plays a federation. TASK-536 may want it for its end-to-end test.
zaddy/test.py, a manual script that had zero-pdp issue its token, went too; the tests of zaddy cover what it tried.
Checked: the steps of just check in go/ but for the known go-jose v3 findings in zaddy (TASK-522); api-lint not run, no contract changed.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
go/pdp is gone with its recipes, image, guides and the e2e setup of zero-pep-proxy that built it. The last version is go/pdp/v0.24.0, the successor zeta-authserver. What only it held, and where that is now, is in the notes. The PDP backend of zero-pep-proxy stays for TASK-536.
<!-- SECTION:FINAL_SUMMARY:END -->
