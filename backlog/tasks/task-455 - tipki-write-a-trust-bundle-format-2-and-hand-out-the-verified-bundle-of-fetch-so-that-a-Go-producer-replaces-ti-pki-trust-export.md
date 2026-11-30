---
id: TASK-455
title: >-
  tipki: write a trust bundle (format 2) and hand out the verified bundle of
  fetch, so that a Go producer replaces ti pki trust export
status: Done
assignee: []
created_date: '2026-11-30T20:14:00Z'
updated_date: '2026-11-30T21:01:00Z'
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
- [x] #1 tipki has an encoder of bundle format 2; ParseBundle(encode(b)) equals b, and ti-pki reads what it writes (shared corpus or interop test)
- [x] #2 tipki/fetch has a function that fetches once over the host's client and returns the verified tipki.Bundle, with the same checks as Trust and no I/O of its own beyond that client
- [x] #3 A bundle written from it loads in tipki/bundlefile exactly as one of ti pki trust export does
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
1. tipki: Bundle.Encode, format 2 as ti-pki writes it (field order, *_meta with fetched_at and source http; FetchedAt in whole seconds, a bundle without TSLSignature refused). ParseBundle(Encode(b)) == b.
2. Interop: Go writes spec/pki-path/testdata/bundle-go.json (TIPKI_BLESS=1), a Go test holds Encode to it, ti-pki's path_corpus reads it with Bundle::from_slice and checks its fields.
3. fetch: Fetch(ctx, env, client, opts...) (*tipki.Bundle, error): one download and verification through the same code as Trust (hash over https, list/sig/ocsp marked self-verifying, roots, LoadTrustStore, signer status online if no .ocsp), no background refresh. Label '<env> <fetched_at>' as ti pki trust export.
4. Test: Fetch against the fake hosts, Encode, bundlefile loads it as it loads ti-pki's bundle; README, release notes, go/tipki minor.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Built on feat/tipki-bundle-writer: tipki.Bundle.Encode writes format 2 in ti-pki's field order, one fetch time (whole seconds, source http) for every part; refuses what ParseBundle would refuse (no roots, list, signature or time). spec/pki-path/testdata/bundle-go.json (TIPKI_BLESS=1) holds three bundles tipki writes; ti-pki's bundle_001 reads it beside bundle.json, anchor now checked too. fetch.Fetch(ctx, env, client, opts...) shares prepare and fetch with New (same hash, list, signature, .ocsp, roots, LoadTrustStore, online signer status), returns the verified bundle labelled '<env> <RFC 3339>' as ti pki trust export does; nothing runs after it. Test: a fetched bundle written by Encode loads in bundlefile to the same store as the same material in ti's shape. go check-changed, lint golangci modernize, rust check-changed green.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
go/tipki v0.35.0: Bundle.Encode writes a trust bundle in format 2 as ti pki trust export does (ParseBundle, bundlefile and ti-pki read it back; bundle-go.json in spec/pki-path, read by ti-pki's bundle_001), and fetch.Fetch downloads and verifies once with the checks of fetch.New over the host's client and returns the verified Bundle labelled '<env> <RFC 3339>'. A fetched bundle written by Encode loads in bundlefile to the same store as ti's. Hosts pinned to v0.35.0. zeta-authserver-go told.
<!-- SECTION:FINAL_SUMMARY:END -->
