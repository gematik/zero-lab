---
id: TASK-517
title: 'jwz 0.3.0: dependencies at their latest releases, published on crates.io'
status: In Progress
assignee: []
created_date: '2026-12-06 10:46'
labels:
  - jwz
  - release
dependencies: []
priority: medium
ordinal: 515000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Maintainer, 2026-12-06: raise jwz's dependencies to their latest releases and publish jwz on crates.io. 0.2.1 is published; Unreleased holds breaking changes (TASK-275), so the release is 0.3.0.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Every dependency of jwz, dev and target-specific included, requires its latest release, or the reason it cannot is recorded
- [ ] #2 The release steps of rust/docs/development.md Part B pass: release notes, mutation score if jwz has a threshold, just audit, gated suites of jwz recorded
- [ ] #3 jwz 0.3.0 is tagged rust/jwz/v0.3.0 and published on crates.io
<!-- AC:END -->
