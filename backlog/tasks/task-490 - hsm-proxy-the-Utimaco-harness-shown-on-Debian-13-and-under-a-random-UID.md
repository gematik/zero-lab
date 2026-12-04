---
id: TASK-490
title: 'hsm-proxy: the Utimaco harness shown on Debian 13 and under a random UID'
status: To Do
assignee: []
created_date: '2026-12-03 21:03'
updated_date: '2026-12-04 14:59'
labels:
  - hsm-proxy
  - images
  - parked
dependencies: []
priority: medium
ordinal: 489000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Split from TASK-479 (2026-12-03). The images moved to Debian 13 (trixie) and USER 65532:0; vendor/utimaco/Dockerfile was changed accordingly (chown -R 65532:0 and g=u on /opt/utimaco/sim, USER 65532:0), but just hsm-proxy-utimaco was not run: it needs an emulated x86_64 Docker context (colima --arch x86_64 --vm-type qemu, see vendor/utimaco/README.md), not present on the machine at the time. SoftHSM2 and p11-kit were shown on trixie.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 just hsm-proxy-utimaco passes on the trixie images, the run recorded
- [ ] #2 The Utimaco simulator and the sidecar run as UID 1000770000 with group 0
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04: TASK-445 moved the recipe's tmpfs to /run/hsm-proxy and /run/secrets/hsm-proxy/pin; the run here shows them too.

2026-12-04: parked by the maintainer until further notice.
<!-- SECTION:NOTES:END -->
