---
id: TASK-511
title: >-
  ti-hsm-sidecar: HTTP in the proto's mapping instead of gRPC,
  ti-hsm-pkcs11-sidecar on PKCS#11
status: In Progress
assignee: []
created_date: '2026-12-06 09:26'
updated_date: '2026-12-06 09:32'
labels:
  - hsm
  - dependencies
dependencies: []
priority: medium
ordinal: 509000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Maintainer, 2026-12-06: our servers talk HTTP only, preferably over a Unix socket, to an HSM sidecar; no gRPC server in our sidecars, gematik's clients use gematik's HSM proxy. rust/ti-hsm-proxy becomes the crate ti-hsm-sidecar, its PKCS#11 build the image ti-hsm-pkcs11-sidecar. The interface is the google.api.http mapping that hsm-proxy.proto (A_28829) declares, with a written profile for what HttpRule and proto3's JSON mapping leave open (TASK-506 notes). hyper approved as a direct dependency (maintainer, 2026-12-06).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The crate is ti-hsm-sidecar, the PKCS#11 image ti-hsm-pkcs11-sidecar; AGENTS.md, READMEs, justfile and images follow
- [ ] #2 The six operations are served as the proto's HTTP mapping over HTTP/1.1 on a Unix socket, TLS, mTLS or accepted plaintext, with A_28830's callers on mTLS
- [ ] #3 A profile document fixes errors (google.rpc.Status JSON, HTTP status from google.rpc.Code), key_id characters, health, unknown fields, content type and limits; one test per rule
- [ ] #4 The gRPC server, grpc.health.v1 and its generated server code are gone; probes ask /v1/health
- [ ] #5 Fuzz targets for the request bodies the sidecar parses
<!-- AC:END -->
