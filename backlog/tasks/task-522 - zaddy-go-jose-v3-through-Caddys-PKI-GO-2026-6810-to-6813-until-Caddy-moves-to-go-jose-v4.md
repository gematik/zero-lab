---
id: TASK-522
title: >-
  zaddy: go-jose v3 through Caddy's PKI, GO-2026-6810 to 6813, until Caddy moves
  to go-jose v4
status: To Do
assignee: []
created_date: '2026-12-11 15:36'
labels:
  - zaddy
  - security
  - external
  - upstream
dependencies: []
priority: high
ordinal: 520000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
govulncheck in go/zaddy reports github.com/go-jose/go-jose/v3 v3.0.5 (GO-2026-6810 DoS parsing JWKs with RSA keys, GO-2026-6811 panic in CBC-HMAC, GO-2026-6812 stack exhaustion on nested JSON, GO-2026-6813 panics in JSON and CBC-HMAC). v3 gets no fix; v4 has it (4.1.5, 4.1.6). It comes in through github.com/caddyserver/caddy/v2 v2.11.9: caddyconfig/httpcaddyfile imports modules/caddypki, which imports github.com/smallstep/certificates v0.30.2 (the latest), whose authority uses go.step.sm/crypto/jose on go-jose v3. go.step.sm/crypto v0.94.0 is on go-jose v4, but smallstep/certificates v0.30.2 does not build with it (tried 2026-12-11). Reachable only when a Caddy configuration uses the internal CA (tls internal, local_certs, the pki app) or acme_server; zaddy calls none of them. Maintainer, 2026-12-11: wait for the fix upstream, no exception and no module cut in zero-caddy. Found under TASK-521.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 zaddy on a Caddy release whose dependency graph has no go-jose v3, or v3 gone otherwise
- [ ] #2 govulncheck in go/zaddy is clean
<!-- AC:END -->
