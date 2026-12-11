---
id: TASK-523
title: >-
  Go: every module's dependencies at their latest versions, tidy, patch releases
  where a module changed
status: Done
assignee: []
created_date: '2026-12-11 15:54'
updated_date: '2026-12-11 16:41'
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
- [x] #1 just upgrade and just tidy leave every module at its latest compatible dependencies; a module new to a graph is reported to the maintainer
- [x] #2 just check green but for TASK-522's known go-jose v3 finding in zaddy
- [x] #3 Each module that changed since its tag is tagged with a patch release, gated suites run or waived, ReleaseNotes and AGENTS.md follow
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-11: just upgrade; zaddy holds quic-go v0.63.0 and go.step.sm/crypto v0.91.0 (newer break Caddy 2.11.9 and smallstep). New indirect modules only in zaddy, approved by the maintainer. Caddy master was tried: no go-jose v3, but diverged from 2.11.x (103 fixes missing); the maintainer stays on 2.11.9. Gated: kv-postgres-test, kv-e2e-test, oidf-test offline green; live suites waived. Releases in rounds by dependency: brainpool, egress, pkcs12, kv/postgres, pep, metsubushi; tipki; idpd; pep/proxy, epa, zaddy.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Every Go module at its latest compatible dependencies and tidy. zaddy stays on Caddy 2.11.9 with quic-go v0.63.0 and go.step.sm/crypto v0.91.0; go-jose v3 remains (TASK-522). just check green but for that finding; kv-postgres-test, kv-e2e-test and the offline oidf-test passed; live suites waived by the maintainer. Tagged: brainpool v1.4.2, egress v0.3.1, pkcs12 v1.0.0-rc.6, kv/postgres v0.15.1, pep v0.30.1, metsubushi v0.3.3, tipki v0.38.1, idpd v0.4.1, pep/proxy v0.7.1, epa v0.31.1, zaddy v2.11.9-zero.3, kv/mariadb v0.6.2, oidftest v0.2.1. pdp frozen. AGENTS.md rows unchanged: no new modules or features.
<!-- SECTION:FINAL_SUMMARY:END -->
