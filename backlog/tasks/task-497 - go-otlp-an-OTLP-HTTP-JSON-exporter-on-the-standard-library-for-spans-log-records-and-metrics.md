---
id: TASK-497
title: >-
  go/otlp: an OTLP/HTTP-JSON exporter on the standard library for spans, log
  records and metrics
status: Done
assignee: []
created_date: '2026-12-04 17:31'
updated_date: '2026-12-04 19:36'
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
- [x] #1 Spans, log records (security events as log records with EventName) and metrics are pushed over OTLP/HTTP JSON to one endpoint, received by otelcol-contrib in a test
- [x] #2 Batched through a bounded queue that drops and counts what it drops; the request path never waits
- [x] #3 On shutdown the queue is flushed within a grace period, so a Job that ends loses nothing within it
- [x] #4 The endpoint is configured in the transport grammar of servers.md rule 29 (https with a CA, plaintext only where accepted) and validated at start
- [x] #5 Without an endpoint there is no telemetry and the program works unchanged
- [x] #6 Libraries report through a small interface of their own; only a host's cmd wires the exporter; the module has its row in AGENTS.md, its fuzz target for what it parses, tests named after these criteria
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. Module go/otlp, standard library only (encoding/json/v2 as the Go profile asks), EUPL headers, AGENTS.md row, go.work.
2. ConfigFromHost(getenv, readFile, HostVariables(prefix), service): <P>_OTLP_URL (unset: no telemetry, nil *Exporter, every call a no-op), https:// with <P>_OTLP_TLS_CA_PATH and optional client certificate, http:// only on loopback or with <P>_OTLP_PLAINTEXT_ACCEPTED=true (rule 29); refused at start otherwise. Config carries an HTTPClient the host may replace. LogValue for the start report (rule 7).
3. Exporter: spans (Start/End with W3C trace context in ctx; traceparent extract and inject, fuzzed), log records (an slog.Handler that tees records to OTLP with trace and span IDs; event.name becomes the log record's eventName, for security events), metrics (Counter, Histogram, Gauge, cumulative; attribute sets bounded per instrument, overflow series).
4. Bounded queues per signal, non-blocking: a full queue drops and counts (otlp.dropped by signal); batches by size or interval; POST to <url>/v1/traces, /v1/logs, /v1/metrics as OTLP/JSON.
5. Shutdown(ctx): no new records, queues and the last metrics flushed until ctx's deadline, what is left counted.
6. Libraries report through interfaces of their own (one method, slog.Attr for attributes); *otlp.Counter etc. satisfy them; only a host's cmd imports go/otlp.
7. Tests named after the criteria against httptest; a gated suite against otelcol-contrib (pinned by digest) with just otlp-collector-test; fuzz target for traceparent.
8. Release notes, then tag go/otlp v0.1.0 and tell zeta-authserver-go.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Implemented on feat/go-otlp: config.go (rule 29, ConfigFromHost, secretFileMode copy), encode.go (OTLP/JSON, slog.Attr conversion, 64 attributes, 4096-byte values), exporter.go (bounded queues, batching, Shutdown flush, Stats), trace.go (W3C traceparent, Start, Middleware), logs.go (Handler tee, eventName), metrics.go (Counter/Gauge/Histogram, MaxSeries overflow). Tests named after #1-#6 with -race; FuzzParseTraceparent (2.1M execs, no finding); gated just otlp-collector-test against otelcol-contrib 0.166.0 pinned by digest passes. just check-changed green.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
go/otlp v0.1.0: an OTLP/HTTP JSON exporter of traces, logs and metrics on the standard library for the ZETA servers; caller-supplied http.Client, typed Config with FromEnv for hosts; gated against the OpenTelemetry collector (just otlp-collector-test). Merged to main, tagged go/otlp/v0.1.0.
<!-- SECTION:FINAL_SUMMARY:END -->
