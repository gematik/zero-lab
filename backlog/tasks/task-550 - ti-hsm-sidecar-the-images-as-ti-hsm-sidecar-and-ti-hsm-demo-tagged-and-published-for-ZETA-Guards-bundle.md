---
id: TASK-550
title: >-
  ti-hsm-sidecar: the images ti-hsm-pkcs11-sidecar, ti-hsm-proxy-sidecar and
  ti-hsm-demo, tagged and published for ZETA Guard's bundle
status: In Progress
assignee: []
created_date: '2026-12-20T07:30:00Z'
updated_date: '2026-12-20T10:53:00Z'
labels:
  - ti-hsm-sidecar
  - hsm
  - release
dependencies: []
references:
  - rust/ti-hsm-sidecar/Dockerfile
  - rust/ti-hsm-sidecar/test-hsm/Dockerfile
  - docs/conventions/git-and-releases.md
priority: medium
type: feature
ordinal: 547000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Maintainer, 2026-12-20: ZETA Guard's bundle is to carry the HSM images as it carries every other image (zeta-guard TASK-76), so that its guide can begin with token signing on a demo HSM. The source stays here. The image names of today say little and do not fit each other, so the software HSM is one image instead of two:

| Today | New | For |
|---|---|---|
| ti-hsm-pkcs11-sidecar | ti-hsm-pkcs11-sidecar | the sidecar in front of an HSM's PKCS#11 module, production too; it keeps its name, which says how it reaches the HSM as ti-hsm-proxy-sidecar's does (maintainer, 2026-12-20) |
| hsm-sidecar-test-hsm, hsm-sidecar-test-tools | ti-hsm-demo | the software HSM to try it with: SoftHSM2 behind p11-kit server, hsm-provision, hsm-forward and /opt/hsm/p11-kit-client.so; never production |

ti-hsm-proxy-sidecar keeps its name and is published with the two (maintainer, 2026-12-20): the chart of zeta-guard has keyService.type proxy, which needs it, and it comes from the same crate under the same version. Only the images are renamed: the binaries, their paths in the images (/ti-hsm-pkcs11-sidecar, /usr/local/bin/hsm-provision, /usr/local/bin/hsm-forward, /opt/hsm/p11-kit-client.so), /run/ti-hsm-pkcs11-sidecar and the HSM_SIDECAR_* variables stay, since the chart of zeta-guard probes and mounts them.

What the bundle needs of an image, as metsubushi has it: docker.io/spilikin/<name>:<version>, an index of linux/amd64 and linux/arm64, buildx provenance whose vcs:revision is the commit of the git tag, and that tag on GitHub (zeta-guard's scripts/pins.sh verify checks all of it). The crate is at 0.0.0 without a tag, and rust/Justfile has no recipe that pushes; go/Justfile's docker-push is the model.

Tried on 2026-12-20 from a clean clone of origin/main (725bbf6c): both Dockerfiles build for both platforms with provenance; the images of that build were not started. The p11-kit-client.so differs by platform, and the sidecar loads a module only by its SHA-256, so a guide needs both hashes.

Who uses the old image names outside this repository: zeta-authserver (docker-compose.yaml, e2e/chart/*.yaml, scripts/e2e-chart.sh, scripts/e2e-image.sh), which builds them as :local from here. zeta-guard changes its own mentions in TASK-76.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 One image ti-hsm-demo serves the token by default and has hsm-provision, hsm-forward and p11-kit-client.so; the images hsm-sidecar-test-hsm and hsm-sidecar-test-tools are gone
- [x] #2 The sidecar's image is ti-hsm-pkcs11-sidecar, as before; binaries, paths in the images and variables are unchanged
- [x] #3 just hsm-sidecar-test-hsm passes over unix and tcp with the new images, and Kubernetes manifests, READMEs, operating.md and AGENTS.md name them
- [x] #4 The SHA-256 of p11-kit-client.so for linux/amd64 and linux/arm64 can be read from the published image or the release notes
- [x] #5 The licence texts of what the images contain (crates, SoftHSM2, p11-kit, the Debian packages of the base) can be taken from the images, for who redistributes them
- [x] #6 A just recipe builds and pushes the three images for linux/amd64 and linux/arm64 with provenance, and refuses an untagged crate
- [x] #7 With the maintainer's go for tag and push: the crate is tagged rust/ti-hsm-sidecar/v<version>, the three images are on docker.io/spilikin under that version, built from the tagged commit, and their digests are in this task's notes
- [ ] #8 zeta-authserver has a task for the new names
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Built on feat/hsm-images, 2026-12-20. ti-hsm-demo is one image: the HSM by default, hsm-provision and hsm-forward as entrypoints, the SHA-256 beside p11-kit-client.so. licenses.sh collects the licence texts of the crates and the standard library in each build and stops at a crate without one (tonic-prost takes tonic's, same repository). Passed: just hsm-sidecar-test-hsm over unix and tcp, just hsm-sidecar-hsm-sim, just check-changed; the three images build for linux/amd64 and linux/arm64 with provenance attestations, on arm64 only they were started. Open for #6: just hsm-sidecar-images-push is written and was not run, neither its refusals nor a push. The kubernetes manifests were rendered, not deployed. The release bumps the crate from 0.0.0.

2026-12-20: the PKCS#11 image was ti-hsm-sidecar for a few hours and is ti-hsm-pkcs11-sidecar again before anything was published (maintainer). Released without the Utimaco suite, whose SDK was not available, and without new dependency versions, which wait for cargo vet and a decision on rustls' ring provider (maintainer).

Released 2026-12-20: rust/ti-hsm-sidecar/v0.1.0 at 1114f81c, all gates of just release green. Published for linux/amd64 and linux/arm64, the provenance names that commit, and both platforms of each were started from the registry:
- docker.io/spilikin/ti-hsm-pkcs11-sidecar:0.1.0@sha256:5ef8b97085c13b89d234899b50f463ee1b271f5f3e9b29062f221bbd2b67dc33
- docker.io/spilikin/ti-hsm-proxy-sidecar:0.1.0@sha256:85956aac09c1786c47dac1bedc44aee27283ef670e5a00058b18fac44bea6b32
- docker.io/spilikin/ti-hsm-demo:0.1.0@sha256:58d6488e13e6232e372628997432507b51c1aac8a378fdd7b4698ac98523b774
SHA-256 of /opt/hsm/p11-kit-client.so in ti-hsm-demo 0.1.0:
- linux/amd64 7e66113158ad12f6fb259873590dc3b816b1a57a9ab90f53f56e7f43a0e48b99
- linux/arm64 0963d5d6a495c87695530036a475f9cc38a5cf82aafe8e9edd474ab3de8679b4

just hsm-sidecar-images-push refuses a commit that is not the crate's tag (run on 2026-12-20). Open: #8, the task in zeta-authserver, which the maintainer makes.
<!-- SECTION:NOTES:END -->
