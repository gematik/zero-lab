---
id: TASK-484
title: 'Rust servers: structured JSON log lines in the shape of Go''s slog JSONHandler'
status: Done
assignee: []
created_date: '2026-12-03 16:14'
updated_date: '2026-12-03 16:37'
labels:
  - rust
  - servers
  - observability
dependencies: []
references:
  - docs/design/servers.md
  - rust/ti-hsm-proxy
priority: medium
ordinal: 483000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Decided by the maintainer 2026-12-03: servers.md asks for JSON logs on stdout; hsm-proxy writes plain text with eprintln!. Rust's usual way, tracing with tracing-subscriber's json feature, would add tracing-subscriber, sharded-slab, thread_local, tracing-serde, tracing-log (some with unsafe) and name its fields timestamp/message, unlike Go's time/msg. Instead a small logger of our own, on crates the workspace has (serde_json, jiff), writes one JSON object per line with Go slog's JSONHandler keys (time RFC 3339 with nanoseconds, level DEBUG/INFO/WARN/ERROR, msg, then the attributes in order), so Rust and Go servers (zeta-authserver-go, zero-epa) feed one log schema. It lives in ti-hsm-proxy, the only Rust server, until a second needs it. tracing-subscriber stays the option once the observability specification (DRAFT-1) asks for spans and trace correlation; a formatter could keep this shape then. Subcommands that answer a person or a probe (hsm-proxy health, usage) keep plain text on stderr.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A log line is one JSON object on stdout with time, level and msg first, the attributes after in the order given, strings escaped by serde_json; a test compares exact lines, parses them back and holds the keys to Go slog's
- [x] #2 Every line hsm-proxy and hsm-provision log while serving or provisioning goes through it, with values as attributes (module, module_sha256, token, sessions, keys, listener mode, the error) instead of text; no key material, PIN or data signed in any of them
- [x] #3 No new crate: serde_json and jiff of the workspace; servers.md's log rule and the Rust profile name the shape
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
hsm-proxy and hsm-provision log one JSON object per line on stdout in the shape of Go's slog JSONHandler (time RFC 3339 with nanoseconds UTC, level, msg, then the attributes in order), through ti_hsm_proxy::log on serde_json and jiff of the workspace, no new crate; values are attributes (module, module_sha256, token, sessions, keys, listener, error), health and usage stay plain text on stderr. Tests compare exact lines, parse them back and hold the escaping. servers.md rule 14 and the Rust profile name the shape; tracing-subscriber stays the option once spans are asked for. The test-HSM recipe, which reads the lines, passed with them (HSM restart included); it now states the platform it builds the suites for. Checks before the merge: check-changed, machete, vet, nonprod-absent; the full just check was not run, the Mac's disk having 3 GB free.
<!-- SECTION:FINAL_SUMMARY:END -->
