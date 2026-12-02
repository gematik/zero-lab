---
id: TASK-472
title: >-
  titls: the revocation budget against the TLS handshake timeout, and the egress
  review's findings checked for the ti profile
status: To Do
assignee: []
created_date: '2026-12-02 17:20'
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
- [ ] #1 The revocation budget of a titls handshake is below the TLS handshake timeout of the transports zero-lab's hosts build, by construction or by a documented rule
- [ ] #2 titls' revocation fetches follow no redirect, whatever the host's client does, with a test named after servers.md rule 2
- [ ] #3 Each further finding of the egress review (CertID, Observe) is checked for titls and either covered by a test or its own task
<!-- AC:END -->
