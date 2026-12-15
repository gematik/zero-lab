---
id: TASK-542
title: >-
  httpguard: a limit's decision sets RateLimit and RateLimit-Policy as
  gemSpec_ZETA 2.0.0_CC2 has them
status: To Do
assignee: []
created_date: '2026-12-15T06:55:00Z'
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
- [ ] #1 A decision, or the limiter with it, sets RateLimit and RateLimit-Policy with the limit's name, quota and window; the X- headers go, or stay beside them by the caller's choice, and the release notes say which
- [ ] #2 zeta-pep-proxy and zeta-authserver use it and write no rate-limit header of their own
<!-- AC:END -->
