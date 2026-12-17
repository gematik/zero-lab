---
id: TASK-542
title: >-
  httpguard: a limit's decision sets RateLimit and RateLimit-Policy as
  gemSpec_ZETA 2.0.0_CC2 has them
status: In Progress
assignee: []
created_date: '2026-12-15T06:55:00Z'
updated_date: '2026-12-17T07:30:00Z'
labels:
  - go
dependencies: []
priority: medium
ordinal: 539000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
LimitDecision.SetHeaders writes X-Rate-Limit-Limit, -Remaining and -Reset, which gemSpec_ZETA A_26668-02 asked for. 2.0.0_CC2's A_26668-03 has in their place the headers of draft-ietf-httpapi-ratelimit-headers: RateLimit and RateLimit-Policy (SOLL), beside Retry-After on a 429 (MUSS). zeta-pep-proxy writes them itself for that (its api/limit.go, TASK-71, 2026-12-15): RateLimit-Policy: "<name>";q=<requests>;w=<window in seconds> and RateLimit: "<name>";r=<remaining>;t=<seconds to the window's end>. A decision does not know its limiter's name nor its window, which the policy needs. zeta-authserver uses SetHeaders as it is.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A decision, or the limiter with it, sets RateLimit and RateLimit-Policy with the limit's name, quota and window; the X- headers go, or stay beside them by the caller's choice, and the release notes say which
- [ ] #2 zeta-pep-proxy and zeta-authserver use it and write no rate-limit header of their own
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-16: SetHeaders writes RateLimit-Policy and RateLimit, the X- headers are gone (release notes of go/httpguard v0.5.0). The draft renamed RateLimit's parameters in -12 of 2026-11-20 (r and t became a and w); gemSpec_ZETA names the draft without a version, so both are sent, and a recipient ignores what it does not know. Remove r and t once there is an RFC.
Tried against copies of both programs: zeta-pep-proxy passes with its own headers replaced by SetHeaders and its limiters called address and client (now rate-address, rate-client), but for one test that compares RateLimit as a whole; zeta-authserver builds, its tests and conformance/ still ask for the X- headers. Criterion 2 is open: both are outside this repository.

2026-12-17: rebased on main and merged locally; the steps of just check in go/ pass but for the known go-jose v3 findings in zaddy (TASK-522), api-lint was not run, no contract changed. Open: the release of go/httpguard v0.5.0 and criterion 2, the adoption in zeta-pep-proxy and zeta-authserver.
<!-- SECTION:NOTES:END -->
