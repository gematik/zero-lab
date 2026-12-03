---
id: TASK-465
title: >-
  egress: customer CAs for TLS-intercepting proxies (hospitals), without
  weakening TI trust
status: To Do
assignee: []
created_date: '2026-12-02 07:57'
updated_date: '2026-12-02 20:56'
labels:
  - egress
  - servers
  - security
  - parked
dependencies: []
priority: medium
ordinal: 471000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Maintainer, 2026-12-02: customers such as hospitals break TLS at their proxy and re-sign with a CA of their own; zero-epa, zero-pep-proxy, zero-pdp, zaddy (and ti) must work there, and the system must stay secure. Today servers.md rule 30 refuses it on purpose: https through CONNECT only, 'no extra CA is accepted for egress', so an intercepting proxy fails the handshake (go/egress/proxy.go). ti already has --cacert/--capath, which replace the system roots of the web profile (rust/ti-cli/README.md).

What has to hold, to be worked out in the task, not assumed:
- The rule changes in docs/design/servers.md (rule 30) first, then the code; the language profiles map it.
- A customer CA is trusted for the web profile of egress only (go/egress, ti-tls web): never for TI trust. TSL, TI-PKI anchors, TI TLS (titls / ti-tls ti and konnektor profiles), the VAU, IDP token and discovery signatures are verified as before, so an interceptor can read or block those channels but not forge what they carry.
- Which egress fetches rely on TLS alone (no signature of their own) and so become forgeable by the interceptor; each is listed with its consequence and either accepted, signed-verified, or kept off the customer CA.
- Explicit configuration only: a file named by a *_PATH variable or option, read at start, never picked up from an ambient bundle; added to or replacing the system roots (decide which, with reasons).
- Bounds: a CA certificate only (basicConstraints CA, key and signature rules of the web profile), optionally scoped to hosts; production reports it (rule 7: in the reported configuration and at start with the fingerprint) and a probe or health detail says that egress is intercepted.
- What the web profile's further checks (revocation by OCSP or CRL, validity limits, CT if TASK-425 brings it) do with certificates an interceptor issues, which usually have no revocation source; any relaxation is scoped to the customer CA and named.
- Tests named after the rule: an interceptor CA accepted only where configured, refused for TI channels, a forged TI-signed object still refused through it.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 servers.md rule 30 says when and how a customer CA is accepted for egress, and what never accepts it; the Go and Rust profiles map it
- [ ] #2 go/egress (and ti-tls web for ti) take a customer CA from an explicit file only, report it with its fingerprint, and use it for web-profile egress alone
- [ ] #3 TI trust is unaffected: TSL, TI-PKI, TI TLS, VAU and signed IDP material refuse a certificate under the customer CA; tests prove each
- [ ] #4 A list of egress fetches that rely on TLS alone, each with its decision, is in the task or the rule
- [ ] #5 The behaviour of revocation and the web profile's other checks for intercepted certificates is decided and tested
- [ ] #6 zero-epa, zero-pep-proxy, zero-pdp and zaddy document the setting (variable and mount), and a test runs a host through an intercepting proxy with the customer CA
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-02, maintainer: parked; needs a spike first, later.
<!-- SECTION:NOTES:END -->
