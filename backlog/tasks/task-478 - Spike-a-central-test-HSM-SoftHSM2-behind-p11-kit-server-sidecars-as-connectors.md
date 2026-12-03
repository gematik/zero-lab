---
id: TASK-478
title: >-
  Spike: a central test HSM, SoftHSM2 behind p11-kit server, sidecars as
  connectors
status: Done
assignee: []
created_date: '2026-12-03 14:08'
updated_date: '2026-12-03 14:43'
labels:
  - rust
  - security
  - keys
  - tests
dependencies: []
references:
  - rust/ti-hsm-proxy
  - rust/ti-hsm-proxy/docs/operating.md
priority: medium
ordinal: 478000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
For test operation the maintainer wants one HSM and sidecars that only connect (2026-12-03): several hsm-proxy replicas must share one token and its keys, provisioned once, as with a vendor's network HSM, where the sidecar finds keys and makes none. SoftHSM2 is a library with a local file store and cannot be shared over a network. p11-kit (p11-glue, BSD-3-Clause) forwards a PKCS#11 module: p11-kit server holds the module in one process and serves it on a Unix socket, p11-kit-client.so is the module the clients load; its RPC has no authentication of its own, its transports are a Unix socket, exec (stdin/stdout) and VSOCK, no TCP; mechanism parameters must be serialised by p11-kit, CKM_AES_GCM was added later (IBM patch), version not yet established. Its design is a device forwarded to trusted processes on one host (smart card over ssh, token into a container or VM), not a network HSM. Stage 1 (this task): the socket shared on one host (compose, one pod or node). Stage 2, across pods with an mTLS leg, is decided after this one; it would stretch p11-kit beyond its purpose and is test-only either way.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 An image 'hsm' runs SoftHSM2 behind one p11-kit server on a Unix socket; its components are open source and may be redistributed (public CI possible)
- [x] #2 One provisioning run (hsm-provision through p11-kit-client.so) puts the keys on the token; two or more hsm-proxy instances loading p11-kit-client.so, unchanged, find and serve the same keys and none provisions
- [x] #3 The suites against a token pass through p11-kit-client.so, or each difference is recorded with its cause: AES-GCM with associated data, the not-authentic codes, session recovery, a server that restarts
- [x] #4 Recorded: the p11-kit version needed for CKM_AES_GCM, the cost per call over the socket against SoftHSM2 in process, and a recommendation for stage 2
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. Probe: Debian trixie's p11-kit and softhsm2 (native arm64 on the local Docker), p11-kit server over SoftHSM2, the suites through p11-kit-client.so; establish whether CKM_AES_GCM crosses the RPC and from which p11-kit version. 2. Image 'hsm' (pinned base, p11-kit and SoftHSM2 at the versions found), a compose file: hsm, a one-shot provisioning service, two hsm-proxy services, socket in a shared volume. 3. Run the suites and the two sidecars; measure cost per call. 4. Findings document, recommendation for stage 2.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-03, probe on Debian trixie, native linux/arm64 (Kiri): p11-kit 0.25.5-3 serves SoftHSM2 through p11-kit server on a Unix socket; the token suite through p11-kit-client.so: 13 of 15 green at once, CKM_AES_GCM with associated data crosses the RPC in 0.25.5 (encrypt, decrypt, IV, brainpool, pool on several threads, key attributes, misuse refused). The two failures were SoftHSM2 2.6.1 (Debian's), not p11-kit: run in process without p11-kit, 2.6.1 answers a tag that does not verify with CKR_GENERAL_ERROR, where 2.7.0 answers CKR_ENCRYPTED_DATA_INVALID; p11-kit passes the module's return code through (rpc-server.c, rpc-client.c of 0.25.5 read: no mapping of codes). So the HSM image builds SoftHSM2 2.7.0 from source, as Dockerfile.simulator does. Found on the way: Kiri's VM disk was full (BuildKit state of others 11.8 GB); removed only my own volume hsm-proxy-amd64-target and images.

2026-12-03, stage 1 done on spike/p11kit-hsm. At the maintainer's request the latest releases, built from pinned archives: SoftHSM2 2.7.0 (latest; tag archive SHA-256 as Homebrew) and p11-kit 0.26.6 (2026-11-12; release archive SHA-256 5fda95dc…23c6, its signature good from Zoltan Fridrich, who published the release, key 7A75A648B3F9220C on his GitHub account); built on bookworm, run on distroless cc-debian12:nonroot (about 10 MB each), so p11-kit-client.so fits the production image too. rust/ti-hsm-proxy/test-hsm: Dockerfile (targets hsm and connector), compose.yaml (hsm; provision once; sidecar-a, sidecar-b; network_mode none, read-only, tokens in a volume), README with the findings; tests/shared_pkcs11.rs (gated: what one sidecar signs or encrypts, the other verifies or decrypts); just hsm-proxy-test-hsm runs all and tears it down: shared 1/1, token 15/15, grpc 8/8, recovery 1/1, tcp 2/2 through p11-kit-client.so. Findings: AES-GCM crosses the RPC (0.25.5 and 0.26.6); return codes pass unchanged, the CKR_GENERAL_ERROR seen first was SoftHSM2 2.6.1's; a client's slots are fixed at its C_Initialize (filter.c), so several tokens cannot be initialised in one connection (provision_pkcs11 left out of the p11-kit run, reasoned in the recipe); an HSM restart under running sidecars leaves them failing with CKR_DEVICE_ERROR until restarted (TASK-480); cost per call about 4-5 µs a round trip (sign P-256 36 µs in process against 54-104 µs through the socket). Stage 2 (several hosts, mTLS leg) not built; recommendation: one test HSM per compose project, pod or node, stage 2 only when an environment needs it, after TASK-480. Side findings: TASK-479 (distroless on Debian 13, digests kept current, signatures verified).
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
A central test HSM for development and test operation: SoftHSM2 2.7.0 held by one p11-kit server 0.26.6 (latest releases, pinned archives, built on bookworm, distroless images of about 10 MB), provisioned once, and hsm-proxy sidecars that load p11-kit-client.so unchanged and only connect. just hsm-proxy-test-hsm proves two sidecars serve the same keys and runs the suites through p11-kit (token 15, grpc 8, recovery 1, tcp 2). Findings in rust/ti-hsm-proxy/test-hsm/README.md; follow-ups TASK-479 (distroless on Debian 13) and TASK-480 (recover from an HSM restart); stage 2 across pods follows as its own task, plaintext through socat as the maintainer decided.
<!-- SECTION:FINAL_SUMMARY:END -->
