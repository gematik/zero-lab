---
id: TASK-516
title: >-
  TLS termination for the internet as a module: gemSpec_Krypt's profile, the key
  behind a signer, and limits before a request exists
status: To Do
assignee: []
created_date: '2026-12-06 10:05'
updated_date: '2026-12-06 10:50'
labels: []
dependencies: []
ordinal: 514000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
zeta-pep-proxy-go ends TLS for the internet itself (its docs/tls.md, internal/host: only what gemSpec_Krypt allows, the key behind a crypto.Signer, no wildcard names, ticket keys within 24 hours, hybrid groups prepared and off). zeta-authserver-go's listener takes the standard library's defaults and must not face the internet so (zeta-pep-proxy-go docs/spike-front.md, rows e and g; maintainer 2026-12-06). Lift the termination into a module both use, and add what a server that faces the internet without a proxy in front needs before a request exists:

- a bound on connections, in all and per address (IPv6 by /64), and on handshakes per address and second: rate limits of a binding work only after the handshake;
- the cost of a handshake when the key is in an HSM: every full handshake is a call to the HSM, so resumption is on and the handshake rate is bounded before the signer is asked;
- explicit HTTP/2 limits (concurrent streams, header list size), and the Go version that has the fixes for resets;
- the certificate renewed without a restart, and OCSP stapling (A_26964-02) from a response fetched in the background;
- the client's address behind a load balancer that passes TLS through: the PROXY protocol from named peers only, or none (TASK-510 has the reading of headers; this is its counterpart below HTTP).

Not in it: defence against floods of the network, which is what stands in front.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A module with the profile of zeta-pep-proxy-go docs/tls.md, its tests named after the requirements, moved and not copied
- [ ] #2 Bounds on connections and handshakes, tested with a client that opens more than allowed, and that a held connection does not count against another address
- [ ] #3 The certificate is replaced without a restart; a stapled OCSP response is served and renewed
- [ ] #4 The PROXY protocol is read from named peers alone and refused from others, with a fuzz target
- [ ] #5 servers.md says which rule this implements (5, 15, 24) and zeta-pep-proxy-go uses the module
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-06: zeta-authserver-go and zeta-pep-proxy-go wait for this for 3.0.0-alpha.2; zeta-authserver-go TASK-285 depends on it.
<!-- SECTION:NOTES:END -->
