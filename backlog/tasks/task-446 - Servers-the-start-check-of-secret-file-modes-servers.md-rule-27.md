---
id: TASK-446
title: 'Servers: the start check of secret file modes (servers.md rule 27)'
status: Done
assignee: []
created_date: '2026-11-27T06:21:00Z'
updated_date: '2026-12-04 15:07'
labels: []
dependencies: []
ordinal: 455000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Rule 27 now says a server refuses a secret file that group or others can write, and warns when others can read it. No server checks this yet: zero-pep-proxy (session store key, TLS keys, client keys), hsm-proxy, the kv key files the hosts read. One helper in a shared Go module, used where each command reads a secret file.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A secret file writable by group or others stops the start, naming file and mode
- [x] #2 A secret file readable by others logs a warning naming file and mode
- [x] #3 Tests named after rule 27 for both cases
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04: maintainer: no shared module, 'very lightweight, just coding conventions'. Each module that reads secret files keeps its own secretFileMode (kv keyring, zaddy nonce keys, pep session cookie keys, zero-pep-proxy: database password, TLS key, OIDF private keys, client signing key), with TestServerRule27_ tests; libraries warn through their logger (zaddy, pep), kv and the command through the default. Convention in go/docs/design.md. hsm-proxy (Rust): PIN file and TLS key through config::secret_mode. zero-pdp is frozen and unchanged; zero-epa reads no secret file of its own.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Merged with fix/go-hosts on 2026-12-04; full just check in rust/ and go/ green; see the notes.
<!-- SECTION:FINAL_SUMMARY:END -->
