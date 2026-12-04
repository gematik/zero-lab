---
id: TASK-489
title: 'Images: base image signatures verified, or the decision against it recorded'
status: Done
assignee: []
created_date: '2026-12-03 20:40'
updated_date: '2026-12-04 15:12'
labels:
  - images
  - supply-chain
dependencies: []
priority: medium
ordinal: 488000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Split from TASK-479 #2 (2026-12-03), deferred by the maintainer ('later'). Digest pins already make each build use exactly the pinned bytes; a signature shows that a new digest comes from its publisher when a pin is updated (just images-current names the stale ones). Only the distroless images are cosign-signed (keyless, Google's distroless identity); rust, golang and debian on Docker Hub are not, and carry the official images' provenance and SBOM attestations instead. Options weighed: (a) verify on pin update: images-current runs cosign on a distroless tag's current digest, cosign needed where pins are updated; (b) record only, digest pinning with reviewed updates as the control; (c) verify on every build of the distroless-based images, cosign and registry access in every build.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The maintainer's choice among the options is recorded
- [x] #2 If verification is chosen, a pin cannot be moved to a digest whose signature does not verify, shown by a test against a wrong identity
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04: maintainer chose (a): verify on pin update, in images-current; the other base images stay under (b), digest pins with reviewed updates.

2026-12-04: images-current (rust/, go/) verifies with cosign the pinned and the current digest of every gcr.io/distroless pin under keyless@distroless.iam.gserviceaccount.com, issuer accounts.google.com; one that does not verify is reported UNSIGNED, exit 1. just images-signature-test: distroless static-debian13's current digest verifies under that identity and is refused under another. Both pass; rust's pinned cc-debian13 verifies. cosign (v3.1.6 here) is needed where pins are updated, not in builds. servers.md rule 7 says so.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Option (a): images-current verifies distroless signatures on pin update in both workspaces; the other base images rest on reviewed digest pins.
<!-- SECTION:FINAL_SUMMARY:END -->
