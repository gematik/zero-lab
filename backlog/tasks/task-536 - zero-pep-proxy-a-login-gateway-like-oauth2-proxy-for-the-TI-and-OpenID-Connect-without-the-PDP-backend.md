---
id: TASK-536
title: >-
  zero-pep-proxy: a login gateway like oauth2-proxy for the TI and OpenID
  Connect, without the PDP backend
status: In Progress
assignee: []
created_date: '2026-12-13T13:57:00Z'
updated_date: '2026-12-17T10:32:00Z'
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
- [x] #1 The plan is agreed with the maintainer before code: what oauth2-proxy offers and the proxy does not, each taken or left out with the reason, and whether anything of the token injection stays
- [x] #2 The PDP backend is gone with its settings, documents and e2e setup; PEP_BACKEND=pdp stops the start and says why
- [ ] #3 A user logs in by the IDP-Dienst, by the federation and by a plain OpenID provider, one or several of them in one deployment, and the application behind gets the same identity headers from each
- [x] #4 An application is protected behind forward_auth or auth_request of an edge, and by the proxy standing in front of it alone; an end-to-end test proves both
- [x] #5 Who may enter is decided by configured rules over the verified identity, and by refusal where no rule admits
- [x] #6 Sessions of the release before stay valid or end as the release notes say (server rule 22)
- [x] #7 DESIGN.md, CONFIG.md, DOCKERHUB.md and the row in AGENTS.md describe this product alone
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
PROPOSAL of 2026-12-17, for the maintainer to decide; no code yet. Compared with oauth2-proxy v7.15.6 (its options and endpoints) and with the code of go/pep/proxy at a60dd0cf.

**What the code does today that the task has to change**

- Who can log in, enters. There is no rule: with a public OpenID provider configured, every account of it gets through.
- The headers differ by login. X-Auth-Request-User is preferred_username or sub; Groups is the claim groups, which neither the IDP-Dienst (professionOID, idNummer, organizationName) nor the federation (urn:telematik:claims:*) sends. X-Auth-Request-Identity hands every claim to the application, the KVNR of an insured person with it.
- Access and refresh tokens of the provider login are stored for the life of the session, and nothing uses them.
- There is no health endpoint.

**1. Goes**

PEP_BACKEND=pdp with backend_pdp.go, signer.go, the DPoP key and the tokens in the session, inject: dpop, the gate that exists for it alone where nothing else needs it, the routes key scope, PEP_API_UPSTREAM, and docs/pdp-backend*.md. Each removed setting stops the start and names its end. Tokens of every login are dropped once the ID token is verified.

**2. One identity from three logins**

The session keeps the verified claims as today, and one function reads from them, by the kind of the provider: kind (idpd, oidf, oidc), issuer, subject, TI identifier (Telematik-ID or KVNR), professions (OIDs), organization, name, email (only with email_verified), groups (oidc only). The kind comes from the configuration by the issuer, never from the claims: a plain OpenID provider that sends professionOID gives no profession.

**3. Who may enter**

Named access rules in a YAML file beside the providers. The fields of a rule all have to match, one value of a field is enough, and one matching rule admits:

    access:
      practice:
        - kind: idpd
          profession: [1.2.276.0.76.4.50]
      staff:
        - kind: oidc
          issuer: https://login.example.org
          email_domain: [example.org]

A route names the rules it takes (access: [practice, staff]); behind an edge it is /oauth2/auth?access=practice, as oauth2-proxy has allowed_groups there. Without a name, any rule of the file admits. An unknown name denies. No rules at all stops the start; who wants every login says so with a rule "any: true" for a kind or an issuer. Checked at the login, with a page that says no, and at every request, so a changed rule holds for sessions that exist.

**4. Headers**

X-Auth-Request-User (subject), -Email, -Groups, -Preferred-Username as oauth2-proxy has them, and for the TI X-Auth-Request-Profession and -Organization. The TI identifier and the whole identity go out only where the route or the deployment asks for them (headers: [ti_id, identity]), as either may be a KVNR. All of them are removed from what a client sends, as today.

**5. From oauth2-proxy**

Taken: /ping and /ready; a check of the configuration without a start (--config-test); sign-out at the provider where a plain OpenID provider announces end_session_endpoint; access rules per request.
There already: several providers, forward_auth and gateway, 401 for APIs, templates, sealed sessions in Postgres, local snapshot, websockets through the reverse proxy.
Left out: bearer tokens past the login (pep and zaddy do that), htpasswd, trusted IPs, skip-auth by regular expression (gate: none on a route prefix does it), skipping TLS verification, tokens to the application, redirects to other domains, refresh at the provider (no token is kept, the session has its end), Redis.

**6. Sessions of the release before (server rule 22)**

They stay valid: the stored claims do not change, the token fields are ignored on reading. They are judged by the new rules from the first request on. A deployment with PEP_BACKEND=pdp does not start, so it has none.

**7. Order, each a commit that passes the checks**

a) remove the PDP backend and the tokens; b) identity and headers; c) access rules; d) /ping, /ready, --config-test, sign-out; e) the end-to-end test of criterion 4, with oidftest for the federation and the mock provider of go/pdp/v0.24.0 as test code for plain OpenID Connect; f) documents; the release go/pep/proxy v0.9.0 with the pins of tipki, idpd, kv and httpguard raised.

**To decide**

1. Token injection goes completely (proposed), or stays for a ZETA authorization server.
2. No access rules: the start stops (proposed), or every login enters as today with a warning.
3. The TI identifier reaches the application only where asked for (proposed), or always.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-17 (TASK-535): the PDP backend has no end-to-end setup any more. A mock provider for plain OpenID Connect is in the tag go/pdp/v0.24.0, authzserver/mockidp, should the end-to-end test of criterion 4 want one.

2026-12-17: to step 5 of the plan: /ping and /ready answer on a listener of their own, not on the one users reach (servers.md rule 23).

2026-12-17: the maintainer agreed to the plan with its three proposals; built on feat/pep-proxy-login-gateway. Differences from the plan:
- Health is /livez and /readyz on the data port, with a listener of its own by choice, as DRAFT-1 has it, and not /ping and /ready.
- The signed-out page offers the sign-out at the provider as a link; nobody is sent there unasked. It names the client and no ID token, since none is kept. go/openid gets EndSessionURL for it (v0.56.0).
- An address counts only with email_verified: true, also in the header.
- zaddy/session_cookie reads the snapshot and does not know the access rules (DESIGN.md).
Criterion 3 is open for the IDP-Dienst: the end-to-end test runs the plain provider and the federation with their protocols, and stands in for the client of go/idpd, whose own live suite passed the same day. A login by a person with the gematik Authenticator through this build is missing.
Checked: the steps of just check in go/ but for the known go-jose v3 findings in zaddy (TASK-522), api-lint not run, no contract changed; the migration job on PostgreSQL 18; the Caddyfile in Caddy 2 for 401, 403 and 202; the start, -config-test and the probes of the program.
<!-- SECTION:NOTES:END -->
