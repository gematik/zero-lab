---
id: TASK-544
title: >-
  ti-hsm-sidecar, go/hsm: a key agreement (ECDH on P-256), so that the key that
  opens a federation's ID tokens stays in the HSM
status: To Do
assignee: []
created_date: '2026-12-16T13:41:00Z'
labels:
  - ti-hsm
  - go
  - keys
dependencies: []
references:
  - A_28829
  - A_23196
  - A_23193-01
priority: low
type: external
ordinal: 541000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found in zeta-authserver TASK-363 (2026-12-16). oidf takes the ID token key as oidf.KeyAgreement (Public, ECDH), so that it may live in an HSM, and go/hsm has nothing that satisfies it: gematik's hsm-proxy.proto (A_28829) has Sign, GetPublicKey, Encrypt, Decrypt (AES-256-GCM only), GetCertificate and HealthCheck, and no key agreement. The key of a relying party that opens ECDH-ES ID tokens (gemSpec_IDP_Sek A_23193-01) is a file therefore. Waits on gematik's answer to zeta-backlog TASK-89, since the sidecar serves the proto's operations and none of its own: an operation added to the proto, or the key taken into the process wrapped under a key-encryption key of the HSM, which the interface has already (Decrypt) and which would need no change here.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 With the operation gematik specifies: the sidecar offers it over PKCS#11 (CKM_ECDH1_DERIVE) for a key of a kind of its own that does nothing else, and go/hsm returns an oidf.KeyAgreement for it
<!-- AC:END -->
