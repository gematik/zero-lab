---
id: TASK-503
title: >-
  egress: reviewed and reduced to the essential functionality, compact clean
  code
status: Done
assignee: []
created_date: '2026-12-05 08:56'
updated_date: '2026-12-05 10:55'
labels: []
dependencies: []
ordinal: 501000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Review go/egress (4,277 lines incl. tests) and keep only what its hosts (pep/proxy, zaddy, epa, idpd) and the rules (servers.md rule 30, the web TLS profile, spec/pki-validation) need. Every security property stays; removed API or behaviour is named with its reason.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Every exported identifier is used by a host or required by a rule; the rest is removed
- [x] #2 No security check of the web profile, revocation, redirect or proxy handling is weakened; tests of each rule remain and keep their requirement names
- [x] #3 Code is compact: no duplicated helpers, no dead options, comments explain why
- [x] #4 Hosts compile and their tests pass; just check-changed is green in go/
- [x] #5 README/doc.go, ReleaseNotes and AGENTS.md row match the result
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Fable 5.2 review on branch worktree-agent-a236750f6177a6d13 (66892b81): 4,270 -> 3,735 lines (code 1,905 -> 1,776, tests 2,365 -> 1,959). Proxy, fetcher, timeout and profile constants unexported (hosts reach them through OptionsFromHost); Options.CacheSize, Offline and ErrOffline removed; OCSP and CRL share one status path; the test-only ASN.1 OCSP encoder is replaced by ocsp.CreateResponse. Hosts unchanged. Kept for rules: WebVerifier/Verdict (spec Deviations), Options.Now (TLSV-002), the verdict cache (tls-bench). Added: OptionsFromHost refuses nil getenv/readFile/logger; NewWebVerifier(nil) trusts no root. just check-changed green in go/.

Maintainer: keep Options.Now, remove the certHash check (40a77c75).
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
go/egress reduced from 4,270 to 3,686 lines (code 1,905 -> 1,754, tests 2,365 -> 1,932). Proxy, fetcher, timeouts and profile constants internal, reached through OptionsFromHost; CacheSize, Offline, ErrOffline and the certHash check removed; OCSP and CRL share one status path. Hosts unchanged. just check green in go/. Test gaps found by mutation are TASK-504.
<!-- SECTION:FINAL_SUMMARY:END -->
