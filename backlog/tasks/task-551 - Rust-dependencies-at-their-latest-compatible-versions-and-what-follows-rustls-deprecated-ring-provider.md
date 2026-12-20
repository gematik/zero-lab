---
id: TASK-551
title: >-
  Rust: dependencies at their latest compatible versions, and what follows
  rustls' deprecated ring provider
status: To Do
assignee: []
created_date: '2026-12-20T10:56:00Z'
labels:
  - rust
  - deps
  - security
dependencies: []
references:
  - docs/conventions/dependencies.md
  - rust/docs/unsafe-exceptions.md
  - rust/supply-chain/config.toml
priority: medium
type: enhancement
ordinal: 548000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Left out of ti-hsm-sidecar 0.1.0 (TASK-550, maintainer 2026-12-20), though a release brings the dependencies to their latest versions (docs/conventions/dependencies.md rule 6).

Tried on 2026-12-20 with the 29 crates below ti-hsm-sidecar: the tests of the workspace, the SoftHSM2 suite, the demo HSM over unix and tcp, hsm_sim, deny and advisories passed with them. The unsafe of block-buffer 0.12.3, cpufeatures 0.3.2, crypto-bigint 0.7.12, getrandom 0.4.4, hybrid-array 0.4.16, libc 0.2.192 and memchr 2.8.4 was reviewed against the listed versions without a finding. No advisory is open against the versions in use. Not touched: what only other crates need, such as ml-kem 0.3.8, keccak 0.2.4 and ureq-proto 0.7.2.

Two things stopped it:
- cargo vet has no audit for 21 of the versions (autocfg, cpufeatures, getrandom, httpdate, hyper, hyper-util, indexmap, jiff, jiff-core, jiff-static, libc, memchr, mio, r-efi 7, signal-hook-registry, smallvec, socket2, tokio, tracing, tracing-attributes, tracing-core). Trusting a publisher or raising an exemption is the maintainer's decision, as in TASK-459. Some were days old, libc 0.2.192 of the same day.
- rustls 0.23.48 deprecates rustls::crypto::ring::default_provider ("no support for post-quantum algorithms"), so clippy with -D warnings fails from that version on. ti-tls (verifier.rs, konnektor.rs), ti-hsm-sidecar (transport/tls.rs) and ti-client (http.rs, peer.rs, pkcs12.rs, jwks.rs, connector/session.rs) use it. rustls stays at 0.23.47 until it is decided what replaces it: another provider is a new crypto dependency (rustls' prefer-post-quantum needs aws_lc_rs, a C build), a provider of our own from ring's parts keeps what there is, an allowed deprecation only postpones it.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Decided and written down: the crypto provider of rustls in ti-tls, ti-client and ti-hsm-sidecar, with its cost for static and cross builds and for post-quantum key exchange
- [ ] #2 rustls is at its latest version without an allowed deprecation, or the decision says why not
- [ ] #3 The workspace and the fuzz lock files are at their latest compatible versions, the unsafe of changed core crates reviewed and unsafe-exceptions.md updated
- [ ] #4 cargo vet passes with trusts and exemptions the maintainer approved
<!-- AC:END -->
