---
id: TASK-497
title: >-
  go/otlp: an OTLP/HTTP-JSON exporter on the standard library for spans, log
  records and metrics
status: To Do
assignee: []
created_date: '2026-12-04 17:31'
labels:
  - observability
  - go
dependencies: []
priority: medium
ordinal: 496000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Asked by zeta-authserver-go (its TASK-252 for alpha.2; also zeta-policy-engine and zeta-admin-tools). The maintainer accepted zeta-authserver-go decision-23 on 2026-12-04: an exporter of our own instead of the OTel Go SDK, which measured +7.6 MB and 19 -> 42 modules (grpc, protobuf, genproto, x/net); the prototype is ~236 lines, +34 KB, and otelcol-contrib receives it. A new module go/otlp, standard library only (docs/conventions/dependencies.md). Libraries report only through a small interface; the host's cmd wires the exporter. Relates to DRAFT-1 (observability), which this informs, and TASK-475 (the instrumentation interface of servers.md rule 14), with which the interface must agree.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Spans, log records (security events as log records with EventName) and metrics are pushed over OTLP/HTTP JSON to one endpoint, received by otelcol-contrib in a test
- [ ] #2 Batched through a bounded queue that drops and counts what it drops; the request path never waits
- [ ] #3 On shutdown the queue is flushed within a grace period, so a Job that ends loses nothing within it
- [ ] #4 The endpoint is configured in the transport grammar of servers.md rule 29 (https with a CA, plaintext only where accepted) and validated at start
- [ ] #5 Without an endpoint there is no telemetry and the program works unchanged
- [ ] #6 Libraries report through a small interface of their own; only a host's cmd wires the exporter; the module has its row in AGENTS.md, its fuzz target for what it parses, tests named after these criteria
<!-- AC:END -->
