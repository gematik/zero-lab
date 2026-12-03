---
id: TASK-479
title: >-
  Images: distroless on the current Debian stable (cc-debian13:nonroot), digests
  kept current and base images verified by signature
status: To Do
assignee: []
created_date: '2026-12-03 14:24'
labels:
  - security
  - containers
dependencies: []
references:
  - docs/design/servers.md
priority: high
ordinal: 479000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found 2026-12-03 (TASK-478): every Rust image runs on gcr.io/distroless/cc-debian12:nonroot, pinned by digest (sha256:9dac0a79…, the tag's current digest). Debian 12 is oldstable; its regular security support ended in June 2026 by our knowledge (to be confirmed), LTS since. Google publishes cc-debian13 (trixie, current stable; :nonroot sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 on 2026-12-03). Distroless fits rule 4 (no shell, no package manager, nonroot, signed, SBOM); scratch cannot serve hsm-proxy, which dlopens a vendor's module and needs glibc. Chainguard's glibc-dynamic was weighed: pinning a digest other than :latest needs a subscription. Two gaps besides the version: a pinned digest goes stale when Google rebuilds the tag, with nothing that notices; and the base image's cosign signature is not checked anywhere.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Every distroless image (ti-hsm-proxy Dockerfile, Dockerfile.simulator, test-hsm, and any other Rust or Go image on distroless) uses cc-debian13:nonroot (or the static variant where no C runtime is needed), and its build stages build against trixie's glibc
- [ ] #2 A check reports a pinned base image digest that is no longer its tag's current one
- [ ] #3 The base images' signatures are verified (cosign) where they are pulled for a build, or the decision against it is recorded
- [ ] #4 servers.md rule 4 and the language profiles name the current Debian stable, and vendor modules built against an older glibc are shown to load (SoftHSM2, Utimaco's library)
<!-- AC:END -->
