---
id: TASK-13
title: 'ureq: custom TLS verifier without the unversioned API (watch)'
status: To Do
assignee: []
created_date: '2026-10-09 13:55'
updated_date: '2026-12-04 20:17'
labels:
  - ti-connector-client
  - ti-tls
  - deps
  - watch
dependencies:
  - TASK-249
priority: low
type: external
ordinal: 31000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
ti-connector-client's and ti-tls's ureq adapters use ureq's semver-exempt unversioned transport API (ureq pinned ~3.5) because TlsConfig takes no certificate verifier or rustls ClientConfig: a Konnektor needs Go's semantics (.kon pins, expectedHost as SNI), and ti-tls's profiles need their own verifier. ureq main (after 3.5.1) still offers none. Decision-15 moves both adapters into the host library ti-client (TASK-249), so no published crate carries the pin; this task watches upstream for a way off the unversioned API.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 ureq accepts a custom verifier or rustls ClientConfig and ti-client's transports use it instead of the unversioned API, or the task stays parked with the upstream state noted
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-11-07: the bump to ureq 3.5.1 waits on branch chore/ureq-3.5 (TransportAdapter::new takes the connection's clock, details.current_time): it changes the workspace Cargo.toml, which jwz's browser stamp hashes, and jwz is stamped again only after its pending tasks. Upstream checked: CHANGELOG to 3.5.1 and src/tls/mod.rs on main have no verifier hook.

2026-11-17: upstream ureq is at 3.5.2; we pin ~3.5.1. Still no custom certificate verifier or rustls ClientConfig on TlsConfig as far as the 3.5 line shows; stays parked.

Correction to the note above: whether ureq 3.5.2 accepts a custom verifier was not checked in its changelog; only the version was.

2026-11-17, checked: ureq 3.5.2 CHANGELOG (body limits after decoding, size limit exact, next address on NetworkDown) and src/tls/mod.rs: TlsConfig still takes provider, client_cert, root_certs, use_sni, disable_verification and the unversioned crypto provider; no custom certificate verifier and no rustls ClientConfig. Stays parked.

2026-12-04: ureq is still at 3.5.2 (crates.io); nothing new to check, stays parked.

2026-12-04: archived by the maintainer. Upstream issue algesten/ureq#952 (Transport under semver) open since 2025-02 without progress; no custom verifier or rustls ClientConfig in sight. The ~3.5 pin stays a known compromise in ti-client only (decision-15), reasoned in rust/Cargo.toml; a breaking unversioned API shows in the build.
<!-- SECTION:NOTES:END -->
