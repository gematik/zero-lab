---
id: TASK-458
title: 'ti-cli: jiff 1.0 in place of 0.2'
status: To Do
assignee: []
created_date: '2026-11-30T21:06:00Z'
labels:
  - rust
  - ti-cli
  - dependencies
dependencies: []
ordinal: 466000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The workspace requires jiff 0.2.37 (rust/Cargo.toml), used only by ti-cli; jiff 1.0.3 is out, a semver-incompatible step that cargo update does not take (found while updating the Rust dependencies in TASK-457). Check jiff 1.0's breaking changes against ti-cli's use (time formatting and parsing of the output and --at), the new and dropped transitive crates (jiff-core, jiff-static, jiff-tzdb), whether any of them holds unsafe in a core's tree (it should not: ti-cli is a host), and the MSRV.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 jiff 1.x in the workspace, ti-cli's output and parsing unchanged (its tests and schemas pass)
- [ ] #2 The transitive changes reviewed; no new crate without the maintainer's approval
- [ ] #3 rust just check green; a ti-cli release note entry
<!-- AC:END -->
