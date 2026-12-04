---
id: TASK-475
title: >-
  Go servers: the instrumentation interface of servers.md rule 14, and the
  egress verdicts as its first metric
status: To Do
assignee: []
created_date: '2026-12-02 17:52'
updated_date: '2026-12-04 18:39'
labels:
  - parked
dependencies: []
priority: medium
ordinal: 475000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found in TASK-473 (2026-12-02): no Go server (zero-epa, zero-pep-proxy, zero-pdp, zaddy) emits metrics; go/docs/design.md promises one internal instrumentation interface with an OpenTelemetry or Prometheus exporter chosen in cmd/. The exporter's library is a new dependency and needs the maintainer's decision (CLAUDE.md, dependencies). First metric: the egress verdicts by code and warning, fed from egress.Options.Observe, so that revocation_unavailable is counted, not only logged.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The maintainer decided the exporter (OTLP, Prometheus or both) and its library; the decision is recorded
- [ ] #2 One internal interface instruments the Go servers; the exporter is wired in cmd/, the scrape endpoint only on the admin listener
- [ ] #3 Each host counts its egress verdicts by code and warning, without host names of individual requests if they are unbounded
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04, maintainer: both exporters. Metrics are counted once through one small internal interface; a Prometheus text exposition (hand-written, no client library) is scraped from the admin listener, and go/otlp (TASK-497, own OTLP/HTTP-JSON exporter on the standard library, as zeta-authserver-go decision-23) pushes when an endpoint is set. The operator chooses at start; no new dependency.

2026-12-04, maintainer: parked. The servers of this repository (zero-pep-proxy, zero-epa, zaddy) are left as they are; the observability work is for other productive servers (zeta-authserver-go, zeta-policy-engine, zeta-admin-tools), which take go/otlp (TASK-497).
<!-- SECTION:NOTES:END -->
