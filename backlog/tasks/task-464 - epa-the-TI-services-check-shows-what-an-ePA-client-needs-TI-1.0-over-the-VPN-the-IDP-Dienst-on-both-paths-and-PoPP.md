---
id: TASK-464
title: >-
  epa: the TI services check shows what an ePA client needs: TI 1.0 over the
  VPN, the IDP-Dienst on both paths and PoPP
status: Done
assignee: []
created_date: '2026-12-01 21:11'
updated_date: '2026-12-01 21:16'
labels:
  - epa
dependencies: []
priority: high
ordinal: 470000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Maintainer, 2026-12-01: zero-epa's monitoring through ti probe must focus on the TI VPN, not TI 2.0. A missing VPN is a big issue; what is needed is the IDP-Dienst on the internet and in the TI, PoPP and every TI 1.0 service. The page showed every probe of ti probe, TI 2.0's FHIR-Directory, the service discovery catalog and the VSDM services included, and a VPN that did not answer only as muted 'nicht erreichbar'.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 GET /api/probe carries the probes over ti-vpn and on the internet only idpd-internet and popp; counts and access paths are those of what it carries
- [x] #2 A TI VPN that does not answer is shown as a failure, not muted
- [x] #3 Tests name the rule; just check-changed in go/ green
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
zero-epa's /api/probe keeps every probe over ti-vpn and on the internet idpd-internet and popp (popp-N too), with counts and access paths recounted; a TI VPN that does not answer is red ('TI-VPN nicht erreichbar'). The image carries ti 0.6.5. Released as go/epa v0.29.0; the gated suites were waived by the maintainer.
<!-- SECTION:FINAL_SUMMARY:END -->
