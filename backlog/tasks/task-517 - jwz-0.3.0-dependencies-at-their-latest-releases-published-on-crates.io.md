---
id: TASK-517
title: 'jwz 0.3.0: dependencies at their latest releases, published on crates.io'
status: Done
assignee: []
created_date: '2026-12-06 10:46'
updated_date: '2026-12-06 13:22'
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
- [x] #1 Every dependency of jwz, dev and target-specific included, requires its latest release, or the reason it cannot is recorded
- [x] #2 The release steps of rust/docs/development.md Part B pass: release notes, mutation score if jwz has a threshold, just audit, gated suites of jwz recorded
- [x] #3 jwz 0.3.0 is tagged rust/jwz/v0.3.0 and published on crates.io
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
jwz 0.3.0 published on crates.io and tagged rust/jwz/v0.3.0 (merge 3ea615f3). Dependencies at their latest releases, hax-lib held at 0.4.2 for the hax toolchain; wasm-bindgen 0.2.130 with vet exemptions regenerated. Mutation score 100% (662 of 662) after tests for the mutants the first run missed and two equivalent ones excluded with reasons; just audit green; stamps fresh. ADR 0001 got a second review of the alternatives.
<!-- SECTION:FINAL_SUMMARY:END -->
