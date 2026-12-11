---
id: TASK-520
title: >-
  oidftest: a federation master and sektoral IDP served outside testing.TB, on a
  given address and host name, as a cmd and image
status: Done
assignee: []
created_date: '2026-12-06 16:09'
updated_date: '2026-12-11 15:40'
labels:
  - oidf
  - oidftest
  - testing
dependencies: []
ordinal: 518000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
go/oidftest v0.1.0 serves its federation master and sektoral IDP only through New(testing.TB) on 127.0.0.1 with httptest's certificate, so every entity id and URL is https://127.0.0.1:<port>. A relying party in a cluster reaching it through go/egress under the web profile refuses that: an IP address is no host name to verify (TLSV-024). (The validity cap TLSV-045 is withdrawn since go/egress v0.3.0, so httptest's long lifetime is no longer the obstacle; a short one still does no harm.) So oidftest cannot run as a pod that an end-to-end test of a relying party logs in through. Asked by a consumer, 2026-12-06: a way to run oidftest without testing.TB on a given listen address and public host name, with a server certificate from a given or generated TEST-ONLY CA for that DNS name, the CA exported so the relying party can be given it; ideally a small cmd that serves it, built as an image.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 oidftest can be started without testing.TB on a given listen address with a given public base URL, every entity id and endpoint under it
- [x] #2 The server certificate names the host as a DNS name, is issued by a CA the caller gives or one generated at start, and that CA is written out in PEM
- [x] #3 go/egress under the web profile connects to it with that CA as its roots (a test proves it)
- [x] #4 A cmd serves the master and the IDP from its environment, with an image, all material marked TEST-ONLY and no private key in the repository
- [x] #5 Tagged; README, ReleaseNotes and the AGENTS.md row follow
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. Library: the testing.TB a Federation holds becomes a reporter; New(t) keeps its API. Additive: NewStandalone(publicURL, logger, opts) returns a Federation and its http.Handler without a server; Register returns an error (RegisterRelyingParty fails the test with it); WithOnDemandOnboarding(client, entityIDs) onboards a listed relying party the first time the master or IDP asks for it, fetching its entity configuration (trust on first use, as now). 2. cmd/oidftest-server in the oidftest module: env OIDFTEST_LISTEN, _PUBLIC_URL (https, a DNS name), _TLS_CA_CERT_PATH/_KEY_PATH (both or neither, else generated), _TLS_CA_OUT_PATH, _MASTER_KEY_PATH (else generated), _TRUST_ANCHOR_OUT_PATH, _RELYING_PARTIES, _RELYING_PARTY_CA_PATH; server certificate for the DNS name, 90 days, issued again before it ends; SIGTERM. Everything named TEST-ONLY. 3. Dockerfile on scratch, just image oidftest; mod-check names the one exception, the cmd of the test module itself. 4. Tests: a relying party of go/oidf through go/egress under the web profile logs in against the standalone federation on a DNS name with the exported CA; config refusals. 5. Docs: README/package doc, ReleaseNotes, AGENTS.md, development.md; tag go/oidftest v0.2.0 after merge.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-11: library: Standalone, Handler, Register, WithOnDemandOnboarding; no testing.TB inside a federation. cmd/oidftest-server with OIDFTEST_* (README beside it), image zero-oidftest on scratch, runs read-only under any UID. Test: a relying party of go/oidf over go/egress's web profile with the CA written out logs in, onboarded on demand; the same server by its IP is refused (TLSV-024). Open: just mod-check refuses the cmd, as a non-test package that compiles oidftest; an exception for exactly this package needs the maintainer (auto mode refused to change the check).

2026-12-11: the maintainer finds refusing IP addresses too strict: an IP public URL is taken, the issued certificate names it as an iPAddress, the start warns that go/egress's web profile cannot reach it (TLSV-024). Tested both ways.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
oidftest runs outside testing.TB: Standalone on the caller's TLS server under a public https URL (a host name, or an IP address for clients that verify one), Register, WithOnDemandOnboarding; cmd/oidftest-server and the TEST-ONLY image zero-oidftest with OIDFTEST_*, a server certificate from the deployment or issued by a given or generated CA and written out with the trust anchor. A relying party of go/oidf over go/egress's web profile logs in through it. mod-check excepts this one command. Tagged go/oidftest/v0.2.0.
<!-- SECTION:FINAL_SUMMARY:END -->
