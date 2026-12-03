---
id: TASK-479
title: >-
  Images: distroless on the current Debian stable (cc-debian13:nonroot), digests
  kept current and base images verified by signature
status: Done
assignee: []
created_date: '2026-12-03 14:24'
updated_date: '2026-12-03 21:06'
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
- [x] #1 A check reports a pinned base image digest that is no longer its tag's current one
- [x] #2 Every runtime image follows the maintainer's base policy (2026-12-03): scratch where the binary needs nothing (zero-epa, zero-pdp, zero-pep-proxy, metsubushi, zero-caddy, which leaves alpine); distroless cc on Debian 13 (cc-debian13:nonroot) only where a C runtime is needed (hsm-proxy and its simulator and test HSM, which load PKCS#11 modules); build stages on trixie
- [x] #3 No image runs as root, and each starts under an arbitrary UID with GID 0 (OpenShift): what it writes at run time is group 0 and group-writable; shown by running each with --user 1000770000:0
- [x] #4 servers.md rule 4 and the language profiles name the current Debian stable, and SoftHSM2 and p11-kit are shown to load on it (Utimaco's library: TASK-490)
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-03, maintainer: prefer scratch or other minimal images; distroless only where C is needed; OpenShift compatible; no root.
Audit of the Dockerfiles (main, 2026-12-03):
- zero-pdp: scratch, but no USER: runs as root.
- zero-caddy: alpine 3.23 with ca-certificates, curl, libcap, mailcap; wget of a default Caddyfile and a welcome page from GitHub at build time, no checksum; USER 1000. Deployments mount their own Caddyfile.
- zero-epa, metsubushi, zero-pep-proxy: scratch, USER 65532:65532; zero-epa's writable /tmp, /var/cache/ti, /var/lib/zero-epa owned 65532:65532, not writable under an arbitrary UID.
- Go build stages: golang:1.27 by tag, not pinned.
- hsm-proxy, simulator, test HSM: distroless cc-debian12 nonroot (user 65532, checked), build stages rust@sha256:114c… = Debian 12; test HSM writes /run/p11 and the token directory, owned 65532:65532; its forwarder stage is debian@sha256:e67e… = Debian 12 with socat (a shell script, test only).
- vendor/utimaco: debian 12 with libc6:i386 for the vendor's simulator, no USER (root); test only, needs the SDK.

AC 'signatures verified or decision recorded' split to TASK-489, deferred by the maintainer.

Verified 2026-12-03:
- just images-current (go/, rust/): every pin current; a deliberately stale pin reported, exit 1.
- As --user 1000770000:0: zero-epa writes /tmp, /var/cache/ti, /var/lib/zero-epa; zero-pdp version, zero-pep-proxy --help, metsubushi serves 8080; zero-caddy serves HTTPS on 8443 with a mounted Caddyfile and writes /config/caddy/autosave.json; hsm-proxy --help read-only; the simulator image read-only with tmpfs provisions and reports SERVING; the test HSM stack (hsm, provision, sidecar-a, sidecar-b) all as that UID, sidecars healthy.
- just hsm-proxy-test-hsm on the trixie images: shared 1+1, token 15, grpc 8, recovery 1, tcp 2 passed.
- Found by the runs: COPY of a directory does not keep the build stage's mode (now COPY --chmod=0775); zero-caddy needed /tmp; distroless nonroot's WORKDIR /home/nonroot is 700 and 65532's (now WORKDIR /).
- zero-caddy: high ports 8080/8443 by the maintainer's decision, documented in go/zaddy/README.md.
- just check-changed green in go/ and rust/.
- Not shown: the Utimaco harness (TASK-490), no x86_64 context. Signatures: TASK-489.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Base images on Debian 13 and minimal: scratch for the Go images (zero-caddy leaves alpine), distroless cc-debian13:nonroot only for hsm-proxy and its test images, trixie build stages, all pinned as tag and digest with just images-current naming stale pins. Every image runs as 65532:0 and starts under an arbitrary UID with group 0 (OpenShift), shown for each; zero-pdp no longer runs as root. servers.md rules 4 and 7, the profiles, the zaddy README (high ports) and rust release notes updated. Split: TASK-489 (signatures), TASK-490 (Utimaco on trixie).
<!-- SECTION:FINAL_SUMMARY:END -->
