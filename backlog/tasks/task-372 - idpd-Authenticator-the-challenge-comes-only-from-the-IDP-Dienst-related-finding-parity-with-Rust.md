---
id: TASK-372
title: >-
  idpd Authenticator: the challenge comes only from the IDP-Dienst (related
  finding, parity with Rust)
status: Done
assignee: []
created_date: '2026-11-17T06:45:00Z'
updated_date: '2026-12-04 15:07'
labels:
  - idpd
  - security
dependencies: []
priority: low
ordinal: 387000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
`Authenticator.Authenticate` (`go/idpd/authenticator.go:158-179`) GETs whatever authorization URL it is handed, for zero-epa the Aktensystem's `Location`, and only then checks the challenge's IDP signature. ti-directory-client refuses an authorization URL outside its IDP's origin before anything is fetched or signed (`owner.rs` `to_own_idp`). RFC 9700 has no rule for the Authenticator's role. This is outside the RFC and listed for parity. Found by the RFC 9700 audit of TASK-259 (2026-11-17).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The authorization URL must have the origin of the IDP-Dienst's `authorization_endpoint` from its signed metadata, or nothing is fetched. Test named after the requirement, and the same rule in ti-idpd-client if it lacks it.
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-11-22, maintainer: to be built later, in the Rust sprint (parity with ti-directory-client).

2026-12-04: Go idpd: atIDP before any fetch (scheme and host of the signed authorization_endpoint, no user information); test TestTASK372TheChallengeComesOnlyFromTheIDPDienst. Rust ti-idpd-client lacked it too: challenge::at_idp in authenticate right after discovery, before PuK fetches; test task_372_the_challenge_comes_only_from_the_idp_dienst. zero-epa runs ti idpd authenticate, so it follows; the real Aktensystem redirect is confirmed only by the gated epa-connect-test.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Merged with fix/go-hosts on 2026-12-04; full just check in rust/ and go/ green; see the notes.
<!-- SECTION:FINAL_SUMMARY:END -->
