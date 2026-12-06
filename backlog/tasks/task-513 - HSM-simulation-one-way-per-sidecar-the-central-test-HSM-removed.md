---
id: TASK-513
title: >-
  HSM simulation: the central test HSM as the one way, the per-pod simulator
  image removed
status: Done
assignee: []
created_date: '2026-12-06 09:26'
updated_date: '2026-12-06 15:43'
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
- [x] #1 Each sidecar has one documented way to simulate, started by one just recipe
- [x] #2 What the maintainer confirms is removed, with AGENTS.md, docs/interop.md, READMEs and justfile following
- [x] #3 The admin lifecycle runs against the test HSM in a recipe: provision once, rotate a key while sidecars serve, restart the HSM, and every sidecar follows without a restart of its own
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. The per-pod simulator image goes: Dockerfile.simulator and its mentions (READMEs, operating.md, softhsm2.md, servers.md, Cargo.toml, hsm-provision's doc).
2. The test HSM runs the sidecars in their production image: the connector image becomes tools (hsm-provision, hsm-forward, /opt/hsm/p11-kit-client.so, which needs only libc); compose mounts the module from a volume provision fills, Kubernetes from an image volume (kustomize configured to rewrite it), as an operator mounts a vendor's module. The production image gets its socket directory as group 0's.
3. just hsm-sidecar-test-hsm (unix, tcp) and the manifests in kind prove it.
4. AC3 (rotate while sidecars serve) waits on TASK-514; the proxy sidecar's way (AC1) on TASK-512.
5. AGENTS.md, ReleaseNotes.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-06, maintainer: proposal confirmed; the test HSM stays as the one way, the per-pod simulator image goes.

2026-12-06: Dockerfile.simulator removed; the test HSM's sidecars run the production image with p11-kit-client.so (libc only) mounted: from a volume provision fills under compose, from an image volume under Kubernetes (kustomize rewrites its reference). The connector image is now tools (hsm-provision, hsm-forward, /opt/hsm/p11-kit-client.so). just hsm-sidecar-test-hsm green over unix and tcp, HSM restart included; the manifests ran in kind with Kubernetes 1.37 and the sidecars stayed ready without a restart when the HSM's pod was deleted. Open: AC3 (rotation) after TASK-514, AC1 for ti-hsm-proxy-sidecar after TASK-512.

2026-12-06: AC3 by shared_pkcs11 task_514_running_sidecars_follow_a_rotation_without_a_restart in just hsm-sidecar-test-hsm, unix and tcp (c2e3602a).

2026-12-06: AC1: ti-hsm-pkcs11-sidecar simulates with just hsm-sidecar-test-hsm, ti-hsm-proxy-sidecar with just hsm-sidecar-hsm-sim (gematik's hsm_sim), both in the README.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
The test HSM is ti-hsm-pkcs11-sidecar's one way to simulate (just hsm-sidecar-test-hsm), hsm_sim ti-hsm-proxy-sidecar's (just hsm-sidecar-hsm-sim); the simulator image removed; the admin lifecycle, rotation while sidecars serve and an HSM restart, runs in the recipe.
<!-- SECTION:FINAL_SUMMARY:END -->
