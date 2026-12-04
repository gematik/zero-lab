---
id: TASK-445
title: Examples and images follow the container locations of TASK-444
status: Done
assignee: []
created_date: '2026-11-27T06:20:00Z'
updated_date: '2026-12-04 15:07'
labels: []
dependencies: []
ordinal: 454000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Compose files, .env.example, CONFIG.md, DOCKERHUB.md and e2e examples of zero-pep-proxy, hsm-proxy, zaddy and the trust producer still mount at /tls, /config, /secrets, /keys and /trust. Move them to the locations naming-and-config.md defines. zero-pdp is frozen and keeps /etc/pdp. zaddy keeps Caddy's /config and /data only where Caddy requires them, stated in its README.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Every example outside go/pdp uses the defined locations
- [x] #2 Each image's list of written paths (rule 27) uses them
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04: most examples had moved with TASK-444. Moved now: hsm-proxy's test HSM harness (compose, compose.tcp, Dockerfile, kubernetes/, Justfile recipes incl. hsm-proxy-utimaco, hsm-forward's socket, operating.md): PIN /run/secrets/hsm-proxy/pin/user-pin, sidecar socket /run/hsm-proxy/proxy.sock, test HSM socket /run/p11-kit/hsm.sock; just hsm-proxy-test-hsm passes over unix and tcp. zero-pep-proxy: WORKDIR /etc/zero-pep-proxy (was /etc/pep), DOCKERHUB says secrets apart under /run/secrets/zero-pep-proxy/, the providers example's OIDF keys there, .env.example's database CA under /etc/zero-pep-proxy/ca/. Kept: zaddy's /config and /data (Caddy's, stated in its README), zero-pdp's /etc/pdp (frozen), hsm-proxy-simulator's PIN in its token tmpfs (one writable volume for a development image; its README lists it). The Utimaco recipe's new tmpfs paths are shown only by the TASK-490 run.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Merged with fix/go-hosts on 2026-12-04; full just check in rust/ and go/ green; see the notes.
<!-- SECTION:FINAL_SUMMARY:END -->
