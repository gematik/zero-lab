---
id: TASK-512
title: 'ti-hsm-proxy-sidecar: the same HTTP in, an elder gRPC HSM proxy out'
status: Done
assignee: []
created_date: '2026-12-06 09:26'
updated_date: '2026-12-06 15:43'
labels:
  - hsm
dependencies:
  - TASK-511
priority: medium
ordinal: 510000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Maintainer, 2026-12-06: a second backend of ti-hsm-sidecar, in Rust (maintainer's choice over Go): KeyBackend on gematik's HsmProxyService as a gRPC client (sign_digest as Sign with NONE, public_point as GetPublicKey, encrypt/decrypt, certificate, check as HealthCheck), for ZETA 1.3 and 2.0 HSM proxies and gematik's simulator as is. gRPC stays in this image only; it replaces a separate bridge.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 KeyBackend on a gRPC HsmProxyService over TLS, mTLS or accepted plaintext; the elder's status codes reach the caller as the profile's errors
- [x] #2 The image ti-hsm-proxy-sidecar is static, without cryptoki or dlopen; PKCS#11 and gRPC are features, neither image holds the other's
- [x] #3 The sidecar's suites pass against gematik's hsm_sim unchanged, in a just recipe
- [x] #4 Only the client is generated from proto/; the codegen check stays
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. Features: pkcs11 (cryptoki, the adapter, Pkcs11Backend, provision) and grpc (tonic without transport, tonic-prost, prost, hyper http2 client) beside http; ti-hsm-pkcs11-sidecar needs http+pkcs11, ti-hsm-proxy-sidecar http+grpc.
2. The shared sidecar (listener config, keys file and its reload, health, probes, logging) moves into a library module; the two binaries keep their backend's configuration only.
3. GrpcBackend: KeyBackend on the generated HsmProxyService client over an own HTTP/2 channel (hyper, tokio-rustls): TLS, mTLS, or plaintext the operator accepts (rule 29); a call bounded by a timeout; the elder's status codes mapped to the profile's.
4. Generated client committed under src/backend/grpc/generated, the codegen check compares it.
5. Image ti-hsm-proxy-sidecar static (musl, scratch), no cryptoki; a check that neither image holds the other's.
6. Suite http_grpc against gematik's hsm_sim image (europe-west3-docker.pkg.dev/gematik-pt-zeta-prod/zeta-dcr/hsm_sim:2.0.2, pinned by digest), plaintext, TLS and mTLS, in just hsm-sidecar-hsm-sim.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-06, maintainer: tonic and prost approved, for ti-hsm-proxy-sidecar only (the gRPC client to the elder HSM proxy); ti-hsm-pkcs11-sidecar stays without them.

2026-12-06: GrpcBackend (src/backend/grpc) on the generated client over an own HTTP/2 channel (hyper http2, tokio-rustls, ALPN h2), each call bounded on the backend's runtime; the elder's codes mapped to the profile's (unit test task_512_1). The shared sidecar is the library module sidecar; ti-hsm-pkcs11-sidecar and ti-hsm-proxy-sidecar are thin binaries. Features pkcs11 (default) and grpc; just hsm-sidecar-apart and hsm-sidecar-codegen-check in check and check-changed. Dockerfile.proxy: static musl on scratch. just hsm-sidecar-hsm-sim: gematik's published hsm_sim (europe-west3-docker.pkg.dev/gematik-pt-zeta-prod/zeta-dcr/hsm_sim:2.0.2, by digest) over plaintext, TLS and mTLS, http_grpc 5/5, then the image over mTLS to SERVING. Found: hsm_sim answers a tag that does not authenticate with INTERNAL; passed on as INTERNAL, documented. vet: 21 exemptions with notes, as for hyper in TASK-511; deny green.

2026-12-06: maintainer accepts hsm_sim answering INTERNAL to a tag that does not authenticate: a test system only; the sidecar passes the code on unchanged, no issue upstream.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
ti-hsm-proxy-sidecar serves the sidecar's HTTP interface on keys an elder gRPC HSM proxy holds, over TLS, mTLS or accepted plaintext; the shared sidecar is the library module sidecar; features pkcs11 and grpc keep the images apart (just hsm-sidecar-apart); the client is generated from proto/ and checked (just hsm-sidecar-codegen-check); a static image on scratch; verified against gematik's hsm_sim 2.0.2.
<!-- SECTION:FINAL_SUMMARY:END -->
