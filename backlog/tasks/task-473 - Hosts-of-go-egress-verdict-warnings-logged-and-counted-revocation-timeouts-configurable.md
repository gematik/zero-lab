---
id: TASK-473
title: >-
  Hosts of go/egress: verdict warnings logged and counted, revocation timeouts
  configurable
status: Done
assignee: []
created_date: '2026-12-02 17:21'
updated_date: '2026-12-02 19:04'
labels:
  - go
  - servers
  - security
dependencies: []
priority: medium
ordinal: 474000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Follow-up of TASK-468 and TASK-469 (2026-12-02). go/egress v0.1.0 offers Options.Observe and Options.OCSPTimeout/CRLTimeout; zero-epa, zero-pep-proxy, zero-pdp and zaddy build their egress clients with defaults and drop the verdicts' warnings. revocation_unavailable is what a server gets whose revocation sources an attacker blocks, so it must reach the log and a metric (servers.md rules 14 and 31).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Each host passes Observe and logs a server accepted with warnings or refused at Warn (host, code, warnings), without certificate contents; counting the verdicts as a metric is TASK-475, as no Go server has rule 14's instrumentation yet
- [x] #2 Each host reads the OCSP and CRL timeouts from its configuration under the naming convention, reports them (rule 7), and refuses values that leave the handshake no time
- [x] #3 Tests prove a revocation_unavailable verdict reaches the log
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
go/egress: OptionsFromHost(getenv, readFile, HostVariables(prefix) or HostNames, logger) builds the proxy, OCSPTimeout/CRLTimeout (RevocationTimeoutsFromHost: Go durations in (0, 30 s]) and Observe = LogVerdicts (Warn for a server accepted with warnings or refused, Debug otherwise); Options.LogValue is the start report; NewClient refuses a timeout not beyond OCSP+CRL. zero-pep-proxy (PEP_EGRESS_*), zero-epa (EPA_EGRESS_*), zero-pdp (PDP_EGRESS_*, which now also takes HTTPS_PROXY/HTTP_PROXY/NO_PROXY and its credentials file) and zaddy (egress_ocsp_timeout, egress_crl_timeout in the pep block) use it. Tests: TestServerRule24_RevocationTimeoutsComeFromTheHostWithinBounds, TestServerRule24_TheEgressClientsTimeoutExceedsTheRevocationFetches, TestServerRule7_TheOptionsAreReportedWithoutCredentials, TestServerRule14_VerdictsAreLoggedByWhatTheHostMustSee, TestServerRule14_TheHostsOptionsLogTheVerdicts, zaddy's TestServerRule24_ZaddyTakesTheRevocationTimeoutsFromItsConfiguration. Counting as a metric: TASK-475.
<!-- SECTION:FINAL_SUMMARY:END -->
