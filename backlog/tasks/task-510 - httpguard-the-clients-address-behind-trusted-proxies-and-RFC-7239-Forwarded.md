---
id: TASK-510
title: 'httpguard: the client''s address behind trusted proxies, and RFC 7239 Forwarded'
status: Done
assignee: []
created_date: '2026-12-05 20:28'
updated_date: '2026-12-11 20:51'
labels: []
dependencies: []
ordinal: 508000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
The split of 2026-12-04 puts RFC 7239 Forwarded and the client address behind trusted proxies into httpguard; nothing of it is there yet. The model is zeta-authserver-go api/proxy.go (its TASK-282, maintainer 2026-12-05: an operator's mistake must be no hole), with its tests, fuzz target and README section 'The address of a client':

- A list of trusted proxies (addresses and CIDR prefixes). Headers are read only when the peer is one of them.
- Forwarded (for=), X-Forwarded-For and X-Real-IP are each read from the right; the client is the first address that is no trusted proxy. What is left of it is not read. An entry that is no address (unknown, an obfuscated node) ends the reading of its header.
- Headers that name different clients are believed in neither: the request is the peer's.
- The caller is told what looks misconfigured, without logging here: headers that disagree, and an address of a private network taken as the client's with others named before it (a proxy missing from the list).
- No clock, no logger, no ResponseWriter; a function of the request and the list.

Why not the first address: wherever a proxy adds to the header it got (nginx's proxy_add_x_forwarded_for, many load balancers, and what gemSpec_ZETA A_28439-01 has a PEP do), the first entry is the client's own word. RFC 7239 section 8.1; MDN on X-Forwarded-For, trusted proxy list. ngx_pep and keycloak-zeta take the first (zeta-backlog TASK-42).

Also wanted by zeta-pep-proxy-go: writing the proxy's own Forwarded element (for, host, proto; existing elements kept in order, A_28439-01), and the address for its check of impossible travel (A_28803-01). Its findings register names this for zeta-backlog TASK-42.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The client's address of a request and a list of trusted proxies, read from the right, with a fuzz target; a list a client began changes nothing
- [x] #2 Headers that disagree give the peer, and the caller learns of it and of a likely missing proxy
- [x] #3 Appending the proxy's own Forwarded element with existing elements unchanged
- [x] #4 zeta-authserver-go uses it in place of api/proxy.go, with its tests unchanged
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-06: zeta-authserver-go and zeta-pep-proxy-go wait for this for 3.0.0-alpha.2. Model: zeta-authserver-go api/proxy.go (read from the right past the trusted proxies; headers that disagree are believed in neither; its TASK-282).

2026-12-11: AC1 to AC3 built on branch feat/httpguard-client-address; AC4 is zeta-authserver's own session.

Merged to main and tagged go/httpguard/v0.3.0 on 2026-12-11. AC1-AC3 met in go/httpguard: Proxies, Client (HeadersDisagree, MissingProxy) and AppendForwarded, tests named after A_28440, A_28828, A_28439 and RFC 7239 8.1, fuzz targets FuzzClient and FuzzAppendForwarded. path.go and request.go merged into httpguard.go with the API unchanged; FuzzHasPrefix and FuzzValue dropped as they are no parsers. AC4 is for the zeta-authserver session.

AC4 met in zeta-authserver 3144b10 (its TASK-303): it uses httpguard v0.3.0 Proxies.Client; api/proxy.go keeps only the rate-limited logging of HeadersDisagree and MissingProxy, and its proxy tests pass unchanged.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
go/httpguard v0.3.0 finds the client's address behind trusted proxies (Proxies, Client with HeadersDisagree and MissingProxy) and appends the proxy's own Forwarded element (AppendForwarded), tested after A_28440, A_28828, A_28439 and RFC 7239 8.1, fuzzed by FuzzClient and FuzzAppendForwarded. path.go and request.go became httpguard.go with the API unchanged. zeta-authserver uses it since 3144b10.
<!-- SECTION:FINAL_SUMMARY:END -->
