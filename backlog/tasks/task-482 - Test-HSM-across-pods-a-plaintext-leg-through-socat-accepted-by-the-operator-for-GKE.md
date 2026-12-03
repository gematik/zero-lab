---
id: TASK-482
title: >-
  Test HSM across pods: a plaintext leg through socat, accepted by the operator,
  for GKE
status: Done
assignee: []
created_date: '2026-12-03 14:44'
updated_date: '2026-12-03 19:35'
labels:
  - rust
  - security
  - keys
  - tests
  - containers
dependencies:
  - TASK-478
references:
  - rust/ti-hsm-proxy/test-hsm
  - docs/design/servers.md
priority: medium
ordinal: 481000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Stage 2 of TASK-478, decided by the maintainer 2026-12-03: one central test HSM for sidecars in several pods and on several nodes, as in a GKE test environment. p11-kit has no TCP transport, so a forwarder carries its socket across the network: socat beside the HSM (TCP to its Unix socket) and socat in each sidecar's pod (a Unix socket for p11-kit-client.so to the HSM's Service). The leg is plaintext, which servers.md rule 29 allows inside the cluster once the operator accepts it with a setting of its own, the deployment protecting the connection (GKE: NetworkPolicy admitting only the sidecars' pods, Dataplane V2's encryption between nodes, or a mesh). p11-kit's RPC authenticates nobody: whoever the NetworkPolicy lets through uses the token; acceptable for test keys only. hsm-proxy is unchanged. TASK-480 (recovery after an HSM restart) matters more here, since a dropped leg is a lost connection.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A forwarder image (socat, test-only) refuses to start unless TEST_HSM_PLAINTEXT_ACCEPTED=true, logs the acceptance, and serves either side: TCP to the HSM's socket, or a Unix socket in the sidecar's pod to the HSM's address
- [x] #2 A compose project runs the HSM and each sidecar in separate network namespaces joined only by the forwarders on an internal network; just recipe proves two sidecars serve the same keys and the suites pass over the TCP leg
- [x] #3 Kubernetes manifests for a test namespace (GKE): the HSM as a Deployment with its tokens on a volume and a Service, the provisioning as a Job, a sidecar pod pattern, and a NetworkPolicy admitting only the sidecars' and the Job's pods to the HSM port; README says how they are applied and what protects the leg
- [x] #4 The HSM's README and operating.md say that this is test-only and where production differs (the vendor's network HSM with its own authentication and TLS)
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-03 on feat/test-hsm-tcp. test-hsm/forwarder.sh with the Dockerfile target forwarder (debian:bookworm-slim pinned, socat; not distroless, since the acceptance check needs a shell): refuses without TEST_HSM_PLAINTEXT_ACCEPTED=true (exit 1, checked), logs the acceptance; serve (TCP 5541 -> /run/p11/hsm.sock) or connect (/run/p11/hsm.sock -> TEST_HSM_ADDRESS). compose.tcp.yaml: HSM, provisioning and two sidecars each a 'pod' (container without network plus its forwarder) joined by an internal network; just hsm-proxy-test-hsm tcp: shared 1/1, token 15/15, grpc 8/8, recovery 1/1, tcp 2/2. Found: without nodelay on both TCP ends Nagle with delayed acknowledgements made the token suite take 8.3 s instead of 0.21 s; set. test-hsm/kubernetes (kustomize): StatefulSet of one with tokens on a volume and a Service, provisioning Job with the forwarder as a native sidecar, hsm-proxy-example (2 replicas), NetworkPolicies (only labelled clients to port 5541; the clients only to the HSM and DNS), PIN Secret (fsGroup 65532, 0440) and keys ConfigMap; non-root, read-only, no capabilities; kubeconform -strict for 1.33: 10 of 10 valid. Not applied to a cluster: the contexts configured here are shared GKE clusters (prod, dev, qs) and a kind cluster of the ZETA work, none touched. TASK-480 should come before a test environment relies on it.

2026-12-03, applied to a fresh kind cluster of my own (hsm-proxy-test, Kubernetes 1.37, kindnet; own kubeconfig in the scratchpad, the user's kubeconfig and shared clusters untouched) with an overlay for local images and the module hash: test-hsm-0 ready, the Job completed ('token test-hsm … 4 keys made at random'), both hsm-proxy-example replicas ready (p11-kit-client.so by its SHA-256, forwarder logs the acceptance). NetworkPolicy enforced: a pod labelled as client connects to test-hsm:5541, one without the label is refused. Each sidecar restarted once at first (exit 137, the startup probe after 60 s), while the images were still being loaded and the HSM unreachable: hsm-proxy hangs at start while the HSM is away (TASK-480). Deleting test-hsm-0: the sidecar pods keep their UID and restart nothing, turn unready and stay so; liveness stays green by design (rule 31).
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Merged in 6ba97cad (feat/test-hsm-tcp). The test HSM runs across pods: test-hsm/forwarder.sh (socat, test-only) refuses to start without TEST_HSM_PLAINTEXT_ACCEPTED=true and serves either end of the plaintext leg; compose.tcp.yaml runs the HSM, the provisioning and two sidecars each in its own network namespace joined only by forwarders, and just hsm-proxy-test-hsm tcp passed every suite over the TCP leg (shared 1, token 15, grpc 8, recovery 1, tcp 2); TCP_NODELAY on both ends took the token suite from 8.3 s to 0.21 s. test-hsm/kubernetes (kustomize) holds the HSM as a StatefulSet with a Service, the provisioning Job, an example sidecar deployment and NetworkPolicies; kubeconform -strict for 1.33 found all 10 manifests valid. Left out: the manifests were not applied to a cluster, since the only contexts here are shared GKE clusters and a ZETA kind cluster. TASK-480 (re-initialisation after an HSM restart) should land before a test environment relies on it.
<!-- SECTION:FINAL_SUMMARY:END -->
