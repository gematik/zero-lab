---
id: TASK-466
title: 'egress: revocation fetches and self-verifying requests follow no redirect'
status: Done
assignee: []
created_date: '2026-12-01T06:04:00Z'
updated_date: '2026-12-02 17:43'
labels:
  - go
  - security
dependencies: []
references:
  - go/egress/client.go
  - go/egress/fetch.go
  - docs/design/servers.md
priority: high
type: bug
ordinal: 468000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Security review 2026-12-01. NewTransport (client.go) builds the revocation fetcher on an http.Client with the default CheckRedirect, so OCSP and CRL fetches follow redirects to any host. They are plain http, so anyone on the path, and the forward proxy (rule 30: an untrusted neighbour), can answer with a redirect. A 307 keeps method and body, and Proxy.choose sends loopback direct even with a proxy configured. Proved with a throwaway test: a responder answering 307 to http://127.0.0.1:<port>/quitquitquit made the fetcher send POST /quitquitquit to loopback (the call that ends an Envoy sidecar); GET redirects reach 169.254.169.254 as blind SSRF. A request of NewClient marked SelfVerifying has the same problem: the marking survives the redirect, so egressRule lets the http hop through. Rule 2: no redirects to private ranges.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The revocation fetcher of NewTransport follows no redirect; a 3xx gives no status
- [x] #2 A request marked SelfVerifying is not redirected by the client of NewClient
- [x] #3 Tests named after servers.md rules 2 and 30 cover a 302 and a 307 to loopback, with and without a proxy, and fail before the fix
<!-- AC:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
HTTPFetcher follows no redirect, whatever the host's client does (a 3xx is an answer other than 200, no status); the egress client refuses a redirected request marked SelfVerifying in its Proxy hook (ErrRedirected), so the rule survives a cloned transport. Tests TestServerRule2_* and TestServerRule30_ASelfVerifyingRequestIsNotRedirected cover 302 and 307 to loopback, direct and from the proxy; all failed before the fix. Released in go/egress v0.1.0.
<!-- SECTION:FINAL_SUMMARY:END -->
