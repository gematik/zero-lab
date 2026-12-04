---
id: TASK-440
title: 'Images: the pure Go images on Docker Hub for linux/arm64 too, metsubushi first'
status: Done
assignee: []
created_date: '2026-11-26 14:26'
updated_date: '2026-12-04 18:33'
labels: []
dependencies: []
ordinal: 449000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found by zeta-authserver-go TASK-201 (2026-11-26): its chart brings metsubushi as the demo resource behind the PEP (docker.io/spilikin/metsubushi:0.3.1), and on a node of arm64 (kiri's k3s on Apple silicon) the pull fails: 'no match for platform in manifest'. The image is an OCI index with linux/amd64 and an attestation alone, since just docker-build builds --platform linux/amd64. metsubushi, zero-pdp and zero-pep-proxy are static Go on scratch and build for any platform without cost; a local quickstart of a Guard on a Mac needs arm64. zeta-authserver-go builds metsubushi from this checkout in its chart suite meanwhile.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 just docker-push publishes metsubushi as an index of linux/amd64 and linux/arm64 (docker buildx), and the other pure Go images the same where nothing ties them to amd64
- [x] #2 A tag of metsubushi with both platforms is on Docker Hub, and zeta-authserver-go's chart names it
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04: metsubushi, zero-pep-proxy and zero-caddy build with FROM --platform=$BUILDPLATFORM and GOOS/GOARCH from TARGETOS/TARGETARCH: Go cross-compiles, the target stage is scratch with COPY only, so no emulator. just docker-push pushes one index per image through docker buildx (_platforms: linux/amd64,linux/arm64; zero-epa amd64, it carries ti's x86_64 binary; zero-pdp amd64, frozen). Shown: all three build for both platforms into an OCI index (amd64, arm64 and their attestations); the arm64 metsubushi runs on the arm64 node and answers 200. #2 waits for the merge and the push.

2026-12-04: released go/metsubushi/v0.3.2; docker.io/spilikin/metsubushi:0.3.2 (and latest) is an index of linux/amd64 and linux/arm64, sha256:c84078bca20334e81c3e104f91344857717fa188b27a5ae3516c794be91cd387. Open: zeta-authserver-go's chart names 0.3.2.

2026-12-04: zeta-authserver-go's chart names 0.3.2 on its branch chore/metsubushi-0.3.2 (87b64ef, its TASK-263), not merged; the maintainer takes it from there.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
metsubushi, zero-pep-proxy and zero-caddy are published as one index of linux/amd64 and linux/arm64, cross-compiled onto scratch; metsubushi 0.3.2 is on Docker Hub and named by zeta-authserver-go's chart (maintainer, 2026-12-04).
<!-- SECTION:FINAL_SUMMARY:END -->
