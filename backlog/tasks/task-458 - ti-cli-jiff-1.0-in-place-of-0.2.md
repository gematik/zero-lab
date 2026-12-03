---
id: TASK-458
title: 'ti-cli: jiff 1.0 in place of 0.2'
status: Done
assignee: []
created_date: '2026-11-30T21:06:00Z'
updated_date: '2026-12-03 07:48'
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
- [x] #1 jiff 1.x in the workspace, ti-cli's output and parsing unchanged (its tests and schemas pass)
- [x] #2 The transitive changes reviewed; no new crate without the maintainer's approval
- [x] #3 rust just check green; a ti-cli release note entry
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
jiff 1.1.0 (with jiff-core 1.1.0, jiff-static 1.1.0, jiff-tzdb and jiff-tzdb-platform 1.0.0; no crate added or dropped, MSRV 1.85 below the workspace's 1.96). The only break ti-cli met is Timestamp::to_zoned renamed to to_zoned_datetime; its tests and schemas pass unchanged. ti-cli's fuzz lock follows, the jiff exemptions of cargo vet raised (maintainer 2026-12-03, TASK-459), a ti-cli entry under Unreleased. just check-changed green.
<!-- SECTION:FINAL_SUMMARY:END -->
