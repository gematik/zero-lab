---
id: TASK-521
title: >-
  Go: govulncheck of 2026-12-11, Go 1.27.5, x/net v0.64.0 and go-jose v3 in
  zaddy
status: Done
assignee: []
created_date: '2026-12-11 14:21'
updated_date: '2026-12-11 15:40'
labels:
  - go
  - security
  - zaddy
dependencies: []
priority: high
ordinal: 519000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
just check in go/ fails at govulncheck since 2026-12-11, found under TASK-520 and not caused by it. (1) The standard library of go1.27.4: GO-2026-7038 (encoding/json, encoding/json/v2), GO-2026-7049 and GO-2026-7051 (net/http), GO-2026-7052 (net/http/internal/http2), fixed in go1.27.5; nearly every module is affected. The local toolchain and the golang:1.27 base images, pinned by digest, move to 1.27.5. (2) zaddy: golang.org/x/net v0.63.0 (GO-2026-7051, GO-2026-7052), fixed in v0.64.0. (3) zaddy: github.com/go-jose/go-jose/v3 v3.0.5 through Caddy, GO-2026-6810 to 6813, no fixed version; govulncheck finds traces from zaddy.go, so whether Caddy's paths are reachable in zero-caddy, and what to do, is to be judged.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 govulncheck is clean in every Go module, or a finding without a fix is judged and recorded with the maintainer's decision
- [x] #2 The local toolchain and every golang base image pin are at go1.27.5 (just images-current)
- [x] #3 zaddy on golang.org/x/net v0.64.0 or later
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-11: toolchain go1.27.5 (brew), the six golang:1.27-trixie pins at sha256:0927a69e (1.27.5), zaddy x/net v0.64.0 and x/crypto v0.60.0; govulncheck clean in 21 of 22 modules. go-jose v3 in zaddy has no fix: the maintainer waits for Caddy upstream, TASK-522.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Go 1.27.5 locally and in every golang base image pin; zaddy on x/net v0.64.0. govulncheck clean but for go-jose v3 in zaddy, which has no fix and waits on Caddy (TASK-522), merged with that known exception by the maintainer's decision.
<!-- SECTION:FINAL_SUMMARY:END -->
