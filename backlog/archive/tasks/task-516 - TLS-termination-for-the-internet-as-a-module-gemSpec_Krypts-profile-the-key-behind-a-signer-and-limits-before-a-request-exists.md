---
id: TASK-516
title: >-
  TLS termination for the internet as a module: gemSpec_Krypt's profile, the key
  behind a signer, and limits before a request exists
status: To Do
assignee: []
created_date: '2026-12-06 10:05'
updated_date: '2026-12-06 11:17'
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

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Package go/httpguard/front in the httpguard module (maintainer, 2026-12-06: no module of its own, not in zeta-authserver-go; httpguard is what a server runs before its logic, front is the same below HTTP). Small and standard library only: it imports neither egress nor hsm. What it needs from outside it takes through small interfaces it defines itself (go/docs/design.md: consumer-defined, accept interfaces, return concrete types), satisfied by duck typing; the host's cmd wires the implementations (egress for OCSP, go/hsm for the signer, its log and metrics). go 1.27 (the HTTP/2 reset fixes are in since 1.24.6/1.25.0).

1. Move (AC1). From zeta-pep-proxy-go internal/host: tls.go (profile: TLS 1.2 and 1.3, the four 1.2 suites, ChaCha20 refused after the handshake, P-384 before P-256 by a narrowed config per client, hybrids built and off, ticket keys renewed every 12 h and dropped after 24 h, NoWildcard, A_28976 key strength), keys.go (LoadIdentity, ParseKey, the identity checks, servers.md rule 27 file modes), hsm.go's FuncSigner (a crypto.Signer from a function; go/hsm's Signer satisfies crypto.Signer already), listener.go (rule 29 URL grammar, deadlines, header limit). Tests move with their requirement names; docs/tls.md becomes the package's document. The proxy keeps only its wiring.

2. Bounds before a request exists (AC2, rule 24). A net.Listener wrapper: connections in all and per address (IPv4 /32, IPv6 /64), refused at accept and counted; full handshakes per address and second, refused in GetConfigForClient before the signer is asked; a bound on signer calls in flight, so an HSM is never asked more than it can answer. Explicit HTTP/2 limits through http.Server.HTTP2 (concurrent streams, header list size, receive buffers) and MaxHeaderBytes. Refusals reported through a small interface of front's (the host counts and logs). Tests: a client that opens more than allowed; a held connection of one address does not count against another; a flood of ClientHellos does not reach the signer.

3. Identity in force without a restart, OCSP stapling (AC3, A_26964). GetCertificate reads an atomically swapped identity; files polled (size, mtime, hash; no fsnotify); a refused new identity leaves the old one in force and is reported. Stapling: front defines the interface it asks for a staple (the leaf and issuer in, a DER response and its nextUpdate out), keeps the last good one until nextUpdate and staples nothing rather than a stale one. The fetch (AIA, request, verification of signer, freshness and certID, renewal at half the validity, in the background) is in go/egress, which already parses OCSP; the host wires it. A TI certificate's response through tipki stays open (tls.md Open 4).

4. PROXY protocol v1 and v2 (AC4). Read only from peers in named CIDRs, with a deadline for the header; from any other peer a header is not read and the connection is used as is, or refused when the operator says every peer must send one. The client address it carries is what the bounds of 2 count. Fuzz target for the parser. TASK-510 (httpguard, headers) is its counterpart above HTTP.

5. Rules and handover (AC5). servers.md names httpguard/front under rules 5, 15 and 24; AGENTS.md row of httpguard; ReleaseNotes; httpguard and egress tagged. zeta-pep-proxy-go switches to it and deletes its copy (its session; moved, not copied); zeta-authserver-go TASK-285 takes it (its session).

Order: 1, then 2 and 4 (2 counts what 4 yields), then 3, then 5. Package tests and go vet while building, the full just check once before merging.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-06: zeta-authserver-go and zeta-pep-proxy-go wait for this for 3.0.0-alpha.2; zeta-authserver-go TASK-285 depends on it.

2026-12-06, maintainer: a package go/httpguard/front, kept small; egress wired by the host; dependencies through small consumer-defined interfaces (duck typing), per go/docs/design.md.

2026-12-06, maintainer: not built. Go's crypto/tls defaults are taken as they are (variant B), no module, no package in zero-lab; each server keeps its own listener (zeta-authserver-go already uses the defaults; zeta-pep-proxy-go cuts tls.go down to its certificate and signer). The redundancy between the two is about 60 lines of code (Target, the http.Server, the plaintext checks, readSecret and the key pair), within the convention of tiny helpers per module. The servers record the deviations from gemSpec_Krypt in their tls documents: X25519 and P-521 offered (A_17124-03), ChaCha20, ticket keys accepted for 7 days instead of 24 hours (GS-A_5322), no OCSP stapling (A_26964-02, SOLL). Reviewed by Fable 5.2 the same day.
<!-- SECTION:NOTES:END -->
