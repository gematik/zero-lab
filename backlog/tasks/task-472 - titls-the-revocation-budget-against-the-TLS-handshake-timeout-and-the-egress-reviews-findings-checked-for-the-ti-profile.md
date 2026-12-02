---
id: TASK-472
title: >-
  titls: the revocation budget against the TLS handshake timeout, and the egress
  review's findings checked for the ti profile
status: Done
assignee: []
created_date: '2026-12-02 17:20'
updated_date: '2026-12-02 19:58'
labels:
  - go
  - security
  - tipki
dependencies: []
priority: medium
ordinal: 473000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found while fixing TASK-466 to 469 in go/egress (2026-12-02); nothing changed in tipki there. go/tipki/titls has the pattern egress had before TASK-468: one RevocationTimeout (10 s) for all revocation fetches of a handshake, started in VerifyConnection, beside a TLS handshake timeout the host's transport sets (net/http's default is 10 s too). Under the ti profile revocation fails closed (TLSV-032), so a silent responder ends the handshake either way, but with a timeout instead of the profile's verdict and code. To check, not assume: whether titls' fetches can be redirected (titls.HTTPFetcher over the host's client; tipki/fetch already refuses redirects for trust material), whether an OCSP response is matched by the issuer's CertID (tipki's OCSP checker), and whether the host hears the verdict's warnings (TASK-469's Observe).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The revocation budget of a titls handshake is below the TLS handshake timeout of the transports zero-lab's hosts build, by construction or by a documented rule
- [x] #2 titls' revocation fetches follow no redirect, whatever the host's client does, with a test named after servers.md rule 2
- [x] #3 Each further finding of the egress review (CertID, Observe) is checked for titls and either covered by a test or its own task
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Checked against the egress review: CertID issuer hashes are compared by tipki's OCSP check (ocsp.go, issuerKeyHash/issuerNameHash); a response without nextUpdate cannot be old under the ti profile, as a stapled one must lie within the 10-minute OCSP grace (TLSV-032) and a fetched one within GS-A_5215's 37.5 s of producedAt; delegated responders are those the TSL lists (TUC_PKI_006). The revocation budget (was 10 s, as net/http's TLS handshake timeout) is 5 s, A_26536's abort time of TI responders; Observe and LogVerdicts as in go/egress, wired into zero-epa.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
titls: DefaultRevocationTimeout 5 s (TI responders end a query after 5 s, gemSpec_Perf A_26536), below net/http's 10 s TLS handshake timeout that zero-epa's transport keeps, so a silent responder refuses with ocsp_unavailable instead of a handshake timeout; HTTPFetcher follows no redirect; Options.Observe and LogVerdicts, wired into zero-epa's Aktensystem connections. Tests: TestServerRule2_TheHTTPFetcherFollowsNoRedirect, TestTLSV032ASilentResponderRefusesWithOCSPUnavailable, TestTLSV032TheDefaultRevocationTimeoutFitsInTheHandshakeTimeout, TestServerRule14_TheHostHearsEveryVerdict. CertID and the age of responses were already covered by tipki under the ti profile.
<!-- SECTION:FINAL_SUMMARY:END -->
