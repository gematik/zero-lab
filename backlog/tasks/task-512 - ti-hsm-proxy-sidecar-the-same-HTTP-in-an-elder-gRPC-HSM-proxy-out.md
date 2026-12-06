---
id: TASK-512
title: 'ti-hsm-proxy-sidecar: the same HTTP in, an elder gRPC HSM proxy out'
status: To Do
assignee: []
created_date: '2026-12-06 09:26'
updated_date: '2026-12-06 13:37'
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
- [ ] #1 KeyBackend on a gRPC HsmProxyService over TLS, mTLS or accepted plaintext; the elder's status codes reach the caller as the profile's errors
- [ ] #2 The image ti-hsm-proxy-sidecar is static, without cryptoki or dlopen; PKCS#11 and gRPC are features, neither image holds the other's
- [ ] #3 The sidecar's suites pass against gematik's hsm_sim unchanged, in a just recipe
- [ ] #4 Only the client is generated from proto/; the codegen check stays
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-06, maintainer: tonic and prost approved, for ti-hsm-proxy-sidecar only (the gRPC client to the elder HSM proxy); ti-hsm-pkcs11-sidecar stays without them.
<!-- SECTION:NOTES:END -->
