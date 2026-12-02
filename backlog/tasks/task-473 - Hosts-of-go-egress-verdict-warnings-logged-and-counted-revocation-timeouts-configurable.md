---
id: TASK-473
title: >-
  Hosts of go/egress: verdict warnings logged and counted, revocation timeouts
  configurable
status: To Do
assignee: []
created_date: '2026-12-02 17:21'
labels:
  - go
  - servers
  - security
dependencies: []
priority: medium
ordinal: 474000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Follow-up of TASK-468 and TASK-469 (2026-12-02). go/egress v0.1.0 offers Options.Observe and Options.OCSPTimeout/CRLTimeout; zero-epa, zero-pep-proxy, zero-pdp and zaddy build their egress clients with defaults and drop the verdicts' warnings. revocation_unavailable is what a server gets whose revocation sources an attacker blocks, so it must reach the log and a metric (servers.md rules 14 and 31).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Each host passes Observe and logs a warning (host, warning codes) and counts verdicts by code and warning, without certificate contents
- [ ] #2 Each host reads the OCSP and CRL timeouts from its configuration under the naming convention, reports them (rule 7), and refuses values that leave the handshake no time
- [ ] #3 Tests prove a revocation_unavailable verdict reaches the log and the metric
<!-- AC:END -->
