---
id: TASK-470
title: 'zero-epa: a connect timeout of its own, shorter than the answer''s'
status: Done
assignee: []
created_date: '2026-12-02 08:47'
updated_date: '2026-12-02 20:51'
labels:
  - epa
  - go
dependencies: []
references:
  - docs/design/servers.md
priority: medium
type: enhancement
ordinal: 472000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
A proxy's `timeout` (ProxyConfig.Timeout) is the http.Client timeout of every call to an Aktensystem, the answer included, and it has to fit a document of 25 MiB and more. An Aktensystem that cannot be reached at all (packets dropped, e.g. epa-as-3.ref.epa4all.de over a TI-Gateway that does not route 10.31.194.0/24) is only given up after that whole timeout: GET /api/proxies/{name}/insurants/{kvnr} asks all providers in parallel and answers after 10 s with timeout: 10s, although two providers answered at once. Rule 24 of docs/design/servers.md asks for timeouts on every phase of an outbound call; establishing the connection is a phase of its own and needs far less time than the answer.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 An Aktensystem that does not accept the connection fails after connect_timeout, while a slow answer on an established connection still gets timeout
- [x] #2 A negative connect_timeout, or one longer than timeout, is refused by the configuration's validation, naming the setting
- [x] #3 A proxy configuration takes connect_timeout, bounding the TCP connection to an Aktensystem (not the TLS handshake, see notes); without it a default of a few seconds applies
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. ProxyConfig.ConnectTimeout (yaml connect_timeout), default DefaultConnectTimeout.
2. epa.WithConnectTimeout sets the cloned transport's dialer timeout and TLSHandshakeTimeout; http.Client.Timeout stays the whole call.
3. sessionManager passes it to NewClient.
4. Validate: negative or longer than timeout refused.
5. Tests: an unreachable address fails after connect_timeout, a slow answer still gets timeout; validation cases.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
connect_timeout bounds the TCP dial only, not the TLS handshake: tipki/titls verifies in VerifyConnection and may fetch OCSP/CRL there within DefaultRevocationTimeout (10 s), so a short handshake bound would cut off valid first connections. The first acceptance criterion is narrowed accordingly.

The timeout wraps the base transport's DialContext (dialWithin) instead of replacing it, so a dialer the host brings stays in use and the test can simulate a dial that hangs.

Verified: TestRule24ConnectTimeoutEndsAConnectionThatIsNotMade fails after 10 s without the change and passes in 50 ms with it; TestRule24ConnectTimeoutLeavesTheAnswerToTimeout; the validation cases; `just check-changed` in go/ green.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Merged via PR #100 (eab17cf8) and released in go/epa v0.30.0: connect_timeout (default 3 s) bounds the dial to an Aktensystem.
<!-- SECTION:FINAL_SUMMARY:END -->
