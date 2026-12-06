---
id: TASK-513
title: >-
  HSM simulation: the central test HSM as the one way, the per-pod simulator
  image removed
status: To Do
assignee: []
created_date: '2026-12-06 09:26'
updated_date: '2026-12-06 09:32'
labels:
  - hsm
dependencies:
  - TASK-511
  - TASK-512
priority: medium
ordinal: 511000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Maintainer, 2026-12-06: tidy up to make simulation simple. The central test HSM (test-hsm: SoftHSM2 behind p11-kit server, sidecars that only connect) exists to practise the admin lifecycle as against a network HSM: provision once, rotate, restart the HSM under running sidecars, keys made inside and never outside. A SoftHSM2 per pod cannot do that: every pod has its own token, so like keys need a seed or an import (key material outside the HSM), and a rotation or a restart is per pod. Proposal, confirmed by the maintainer before deletion: the test HSM stays and becomes the one way to simulate; ti-hsm-pkcs11-sidecar runs as its production image with p11-kit-client.so; the per-pod simulator image (Dockerfile.simulator, provisioning inside the sidecar's entrypoint) goes; just hsm-proxy-simulator stays for a developer's local run. ti-hsm-proxy-sidecar runs against gematik's hsm_sim. Plaintext on loopback without acceptance (for gematik's Java provider and ossl_hsm) and the grpc.health socket go with gRPC (TASK-511).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Each sidecar has one documented way to simulate, started by one just recipe
- [ ] #2 What the maintainer confirms is removed, with AGENTS.md, docs/interop.md, READMEs and justfile following
- [ ] #3 The admin lifecycle runs against the test HSM in a recipe: provision once, rotate a key while sidecars serve, restart the HSM, and every sidecar follows without a restart of its own
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-06, maintainer: proposal confirmed; the test HSM stays as the one way, the per-pod simulator image goes.
<!-- SECTION:NOTES:END -->
