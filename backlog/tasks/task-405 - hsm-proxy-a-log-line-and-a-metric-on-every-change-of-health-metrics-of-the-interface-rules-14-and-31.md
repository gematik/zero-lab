---
id: TASK-405
title: >-
  hsm-proxy: a log line and a metric on every change of health, metrics of the
  interface (rules 14 and 31)
status: Done
assignee: []
created_date: '2026-11-20 16:05'
updated_date: '2026-12-03 18:36'
labels:
  - servers
  - hsm-proxy
  - observability
dependencies:
  - TASK-389
references:
  - docs/design/servers.md
priority: medium
ordinal: 418000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
servers.md rule 31 asks that each change of the health state be a log line and a metric; rule 14 asks every server for metrics (rate, errors and duration per endpoint and per dependency, saturation, key-service errors as security signals), exported through one small internal interface, the exporter chosen at the edge, a scrape endpoint only on an admin listener. ti-hsm-proxy (TASK-389) keeps its health in a background check every HSM_PROXY_HEALTH_INTERVAL_MS and reports it through grpc.health.v1 (on the Unix socket of the exec probes, and on a TCP listener) and HealthCheck, but writes nothing when it changes and has no metrics. Outside Kubernetes (systemd, docker) a loss of the HSM is therefore seen only by asking. Found while checking rule 31 (TASK-394).

Metrics need a dependency (prometheus-client, opentelemetry or a hand-written exposition): ask the maintainer with reason, transitive cost, unsafe and unit before choosing. The admin listener for a scrape endpoint is new for the sidecar: decide whether it is one (then rule 23: own port, NetworkPolicy, authentication) or whether OTLP push alone suffices.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Each change of the health state (SERVING ↔ NOT_SERVING, first state after start) is one structured JSON log line on stdout with the old and new state and the reason, without key material, PINs or the data signed
- [x] #2 README (Health in a pod, Not here yet) and ReleaseNotes updated; TASK-394 notes point here
- [x] #3 Tests named after the rules prove the log line on a change (token lost and back, ending)
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Narrowed by the maintainer's decision (notes, 2026-12-03): no metrics in hsm-proxy.
1. The gRPC transport hands each change of health (first state, SERVING <-> NOT_SERVING, ending) with its reason to a callback main gives it; the library writes nothing itself (rule 14).
2. main writes it as one JSON line on stdout: time, level, message, from, to, reason. No key material, PIN or data: the reason is the backend's message, which names the operation, the key and the PKCS#11 code only.
3. Tests: the line's form in main; the changes (store lost and back, ending) through the transport on the memory backend.
4. README and ReleaseNotes; TASK-394's notes point here.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
ZETA Guard as of 2026-11-20 (keycloak-zeta abb8cef1, zeta-guard-helm main):
- Metrics are Prometheus, scraped by the telemetry-gateway (an OpenTelemetry collector, prometheus receiver, static scrape_configs in charts/zeta-guard/values.yaml): Keycloak on its management port authserver:9000/auth-mgmt/metrics (Quarkus Micrometer, KC_METRICS_ENABLED), the PEP's nginx-prometheus-exporter on pep-proxy-svc:9113, OPA on :8181, nginx-ingress on :9113. The job names are load-bearing for the shipped dashboards.
- Traces and logs go by OTLP push to the gateway (KC_TRACING_ENABLED, KC_TELEMETRY_LOGS_ENABLED); ngx_pep alone pushes its metrics by OTLP as well (one gRPC endpoint, OTEL_EXPORTER_OTLP_ENDPOINT). docs/explanations/Telemetry.md says Keycloak's metrics go by OTLP; the chart scrapes them.
- Lesson from keycloak-zeta (quarkus.properties, CVE-2026-40984 family): Quarkus' http-server binder took the HTTP method as an unbounded label and grew without limit until OOM; it is disabled. Every label here must be bounded: key_id only from the keys file, method and codes from closed enums, never a value from the request.
Recommendation: Prometheus exposition on a management listener apart from the interface, like Keycloak's port 9000, so the gateway scrapes it with one more job; OTLP push is not needed for metrics.

Blocked on the detailed observability specification (maintainer, 2026-11-20); the drafted rules and the dependency evaluation are in DRAFT-1.

2026-12-03, decided by the maintainer: hsm-proxy exports no metrics. The host that calls it (zeta-authserver-go, another workload) counts what it used, in its own metrics. So criteria #2, #3 and #4 and the metrics half of #5 fall away; what stays is the log line of each change of health (#1), its test (#5) and the documents (#6). servers.md rules 14 and 31 still ask every server, and a sidecar's change of health, for a metric: the documents say where the sidecar's numbers come from instead (the caller's metrics), and the rules' text is the maintainer's to change.

2026-12-03 on feat/hsm-proxy-health: serve takes a callback for each change (health::Change: from, to, reason); main writes {"time","level":"INFO","msg":"health changed","from","to","reason"} on stdout, the form of the Go servers' slog lines and zeta-authserver-go's message, from STARTING for the first state; RFC 3339 time without a new crate. Tests: the line's form (task_405_1_...), the changes through the transport (store lost and back, ending). README (Health in a pod, Not here yet) and ReleaseNotes updated; TASK-394 notes point here.

2026-12-03, rebased onto TASK-484 and the remote TASK-480: the line goes through ti_hsm_proxy::log (slog's JSONHandler shape), WARN when it turns NOT_SERVING, INFO otherwise; the own formatter is gone. The pool's re-initialisation logs its own line (TASK-480).
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Each change of health (first state, SERVING <-> NOT_SERVING, ending) is handed by the transport to a callback, and hsm-proxy logs it through ti_hsm_proxy::log (TASK-484, slog's JSONHandler shape): 'health changed' with from, to and the backend's reason, which names the operation and the PKCS#11 code, never data; WARN when it turns NOT_SERVING. No metrics, by the maintainer's decision: the calling workload counts what it used; the metrics criteria were removed with the reason in the notes. servers.md rules 14 and 31 still ask a sidecar for a metric, which is the maintainer's text to change. Verified: the line in a unit test, the changes through the transport (store lost and back, ending). README and ReleaseNotes updated; TASK-394 notes point here.
<!-- SECTION:FINAL_SUMMARY:END -->
