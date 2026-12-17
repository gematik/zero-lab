---
id: TASK-536
title: >-
  zero-pep-proxy: a login gateway like oauth2-proxy for the TI and OpenID
  Connect, without the PDP backend
status: To Do
assignee: []
created_date: '2026-12-13T13:57:00Z'
updated_date: '2026-12-17T09:05:00Z'
labels:
  - go
  - pep
  - idpd
  - oidf
  - security
dependencies:
  - TASK-534
references:
  - docs/design/servers.md
  - go/pep/proxy/docs/DESIGN.md
  - go/pep/proxy/docs/gateway.md
priority: medium
type: enhancement
ordinal: 534000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The maintainer decided on 2026-12-13 what zero-pep-proxy is for: authentication of users with the means of the TI, the IDP-Dienst (go/idpd) and the OpenID Federation (go/oidf), and plain OpenID Connect (go/openid) beside them, inspired by oauth2-proxy.

The three logins exist (backend_provider.go), as do the sessions, the identity headers for forward_auth and the gateway. Beside them stands a second product: with PEP_BACKEND=pdp the proxy is a client of zero-pdp and injects DPoP-bound access tokens (backend_pdp.go, signer.go, the dpop routes of the gateway, docs/pdp-backend.md, the e2e setup). It doubles the modes, the settings and the states of a session, and zero-pdp is removed (TASK-535).
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The plan is agreed with the maintainer before code: what oauth2-proxy offers and the proxy does not, each taken or left out with the reason, and whether anything of the token injection stays
- [ ] #2 The PDP backend is gone with its settings, documents and e2e setup; PEP_BACKEND=pdp stops the start and says why
- [ ] #3 A user logs in by the IDP-Dienst, by the federation and by a plain OpenID provider, one or several of them in one deployment, and the application behind gets the same identity headers from each
- [ ] #4 An application is protected behind forward_auth or auth_request of an edge, and by the proxy standing in front of it alone; an end-to-end test proves both
- [ ] #5 Who may enter is decided by configured rules over the verified identity, and by refusal where no rule admits
- [ ] #6 Sessions of the release before stay valid or end as the release notes say (server rule 22)
- [ ] #7 DESIGN.md, CONFIG.md, DOCKERHUB.md and the row in AGENTS.md describe this product alone
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Before the code, for the maintainer's decision:
1. Compare with the current oauth2-proxy: access rules (mail domains, groups), routes without a login, header names, sign-out at the provider, refresh, several providers, session stores. Take what a TI deployment needs.
2. Access rules in the terms of the TI: which verified claims of the IDP-Dienst and of the federation they read (professionOID, Telematik-ID, KVNR), and what the headers carry of them, as little as needed.
3. Token injection: the dpop routes and the per-session key have no user left without the PDP backend. Proposed: they go too, and a client of a ZETA authorization server is not part of this.
4. Order: the PDP backend goes first, as TASK-535 waits for it; then the rules; then the documents.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-17 (TASK-535): the PDP backend has no end-to-end setup any more. A mock provider for plain OpenID Connect is in the tag go/pdp/v0.24.0, authzserver/mockidp, should the end-to-end test of criterion 4 want one.
<!-- SECTION:NOTES:END -->
