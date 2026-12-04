---
id: TASK-493
title: 'zaddy: the revocations database as an address, a user and a password file'
status: Done
assignee: []
created_date: '2026-12-04 13:32'
updated_date: '2026-12-04 13:40'
labels:
  - kv
  - zaddy
dependencies: []
ordinal: 492000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found in TASK-447 (2026-12-04): zaddy's revocations_database_url holds one URL with the password in it, taken apart with SplitURL, where kv/docs/hosts.md and zero-pep-proxy now take the address alone, the user beside it and the password from a file.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 zaddy takes the revocations database as an address without user information, a user and a password file; a URL with user information is refused without repeating it
- [ ] #2 Its docs and examples follow, and the password file's mode is checked as servers.md rule 27 asks
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
No change needed: zaddy keeps no database since TASK-443 and refuses revocations_database_url and its companions at start (zaddy.go, README 'Session cookies'). The gap came from an older release note.
<!-- SECTION:FINAL_SUMMARY:END -->
