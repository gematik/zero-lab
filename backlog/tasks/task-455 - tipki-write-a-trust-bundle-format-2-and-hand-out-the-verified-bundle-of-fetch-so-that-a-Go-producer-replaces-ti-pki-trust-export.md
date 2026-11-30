---
id: TASK-455
title: >-
  tipki: write a trust bundle (format 2) and hand out the verified bundle of
  fetch, so that a Go producer replaces ti pki trust export
status: To Do
assignee: []
created_date: '2026-11-30T20:14:00Z'
labels:
  - tipki
dependencies: []
ordinal: 463000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Asked by zeta-authserver-go (task of zeta-admin-tools: trust ti without the ti binary). A producer (zeta-admin-tools trust ti, job-trust-ti) writes the TI trust bundle that consumers mount and read with tipki.ParseBundle (tipki/bundlefile). Today it runs the Rust ti CLI ('ti pki trust export'), only for this; that keeps a released binary, and amd64 alone, in an otherwise pure Go image. tipki/fetch already downloads the same material natively and verifies it as a mounted bundle is verified: fixed hosts per environment, the list's SHA-256 named by the HTTPS host (A_30044), its detached signature, the signer's OCSP status, roots.json, the anchors of the environment. Two things are missing: (1) tipki reads a bundle but does not write one: an encoder of format version 2, the counterpart of ParseBundle, with the *_meta members, that ParseBundle reads back to the same Bundle and that ti-pki reads too; (2) fetch keeps the verified bundle to itself (Current, Source): a function that fetches once and returns the bundle it verified, for a producer that writes it rather than serves from it. As everywhere in tipki, the transport is the host's: the function takes the *http.Client the host hands it, in a host that uses zero-lab's egress client (egress.NewClient), and the marking of self-verifying requests as a func(context.Context) context.Context (egress.SelfVerifying, WithSelfVerifying), so that the TSL, its signature and OCSP may go over plain http and nothing else does. tipki imports no egress.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 tipki has an encoder of bundle format 2; ParseBundle(encode(b)) equals b, and ti-pki reads what it writes (shared corpus or interop test)
- [ ] #2 tipki/fetch has a function that fetches once over the host's client and returns the verified tipki.Bundle, with the same checks as Trust and no I/O of its own beyond that client
- [ ] #3 A bundle written from it loads in tipki/bundlefile exactly as one of ti pki trust export does
<!-- AC:END -->
