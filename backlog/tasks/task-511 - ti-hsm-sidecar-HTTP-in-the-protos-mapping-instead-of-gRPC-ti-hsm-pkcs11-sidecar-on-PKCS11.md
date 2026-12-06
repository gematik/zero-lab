---
id: TASK-511
title: >-
  ti-hsm-sidecar: HTTP in the proto's mapping instead of gRPC,
  ti-hsm-pkcs11-sidecar on PKCS#11
status: Done
assignee: []
created_date: '2026-12-06 09:26'
updated_date: '2026-12-06 10:45'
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
- [x] #1 The crate is ti-hsm-sidecar, the PKCS#11 image ti-hsm-pkcs11-sidecar; AGENTS.md, READMEs, justfile and images follow
- [x] #2 The six operations are served as the proto's HTTP mapping over HTTP/1.1 on a Unix socket, TLS, mTLS or accepted plaintext, with A_28830's callers on mTLS
- [x] #3 A profile document fixes errors (google.rpc.Status JSON, HTTP status from google.rpc.Code), key_id characters, health, unknown fields, content type and limits; one test per rule
- [x] #4 The gRPC server, grpc.health.v1 and its generated server code are gone; probes ask /v1/health
- [x] #5 Fuzz targets for the request bodies the sidecar parses
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-06, done on branch feat/hsm-sidecar-http (f12f968a, f7a13e7d), not merged. Env prefix renamed HSM_PROXY_ -> HSM_SIDECAR_: 'proxy' now names ti-hsm-proxy-sidecar (TASK-512), so keeping it would mislead; the crate is unreleased. Profile: rust/ti-hsm-sidecar/docs/http-profile.md, HP-1..HP-10, each with hp_N_* tests (src/transport/http/{tests,wire}.rs, keys_file.rs, tests/tcp_pkcs11.rs for HP-9). Health socket dropped: health ready|live asks /v1/health on the listener (unspecified address -> loopback; https pinned to the leaf of HSM_SIDECAR_LISTEN_TLS_CERT_PATH). key_id restricted to 1-128 unreserved characters, the keys file refuses others at start. Plaintext needs acceptance on loopback too. No http-body-util: bodies read with Body::poll_frame. codegen writes only a client into a given directory (nothing committed, codegen-check dropped from check until TASK-512). Fuzz target rust/ti-hsm-sidecar/fuzz request_body (just fuzz-ti-hsm-sidecar); cargo-fuzz is not installed here, so it was built (cargo check) but not run. Runtime crates (default features, excluding ti-*): 106 -> 68; without default features 40 -> 40. LoC without comments/blank: code 4611 -> 5082, unit tests 853 -> 1235, integration 1751 -> 1715; generated 1076 -> 0. just hsm-sidecar-softhsm2 green; just check green in rust/ and go/.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
rust/ti-hsm-proxy is ti-hsm-sidecar; the binary and image ti-hsm-pkcs11-sidecar serve hsm-proxy.proto's google.api.http mapping over HTTP/1.1 (hyper) on the Unix socket, TLS, mTLS or accepted plaintext; profile docs/http-profile.md, HP-1 to HP-10 with tests; gRPC server, grpc.health.v1 and generated code removed, probes ask /v1/health; fuzz target request_body (compiled, not run: no cargo-fuzz); runtime crates 106 -> 68. just check green in rust/ and go/, gated suites green against SoftHSM2.
<!-- SECTION:FINAL_SUMMARY:END -->
