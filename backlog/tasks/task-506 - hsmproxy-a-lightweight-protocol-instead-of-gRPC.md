---
id: TASK-506
title: 'hsmproxy: a lightweight protocol instead of gRPC'
status: To Do
assignee: []
created_date: '2026-12-05 16:05'
labels:
  - hsmproxy
  - dependencies
dependencies: []
priority: low
ordinal: 504000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
go/hsmproxy v0.1.0 speaks gRPC to the HSM proxy sidecar: 202 lines of its own, but 113 linked packages (~95,000 lines without comments: protobuf, grpc, x/net, x/text, x/sys, genproto) and +7.7 MB in a stripped executable against a net/http-only one. The sidecar also offers REST next to gRPC. Later, the maintainer moves hsmproxy to a lightweight protocol on the standard library, which drops the gRPC exception of go/docs/design.md §8.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 hsmproxy talks to the sidecar over a lightweight protocol with net/http only; go.mod has no grpc, protobuf or genproto
- [ ] #2 Wrap, Unwrap, Signer and Health keep their behaviour and tests; the gated sidecar test passes
- [ ] #3 The gRPC exception in go/docs/design.md §8 and the generated internal/pb are gone; .dependencyLicenses, AGENTS.md and ReleaseNotes follow
- [ ] #4 Executable size and linked packages are measured before and after
<!-- AC:END -->
