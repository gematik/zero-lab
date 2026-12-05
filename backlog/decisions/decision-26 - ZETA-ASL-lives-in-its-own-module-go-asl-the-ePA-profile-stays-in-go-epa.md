---
id: decision-26
title: ZETA ASL lives in its own module go/asl; the ePA profile stays in go/epa
date: '2026-12-05 06:33'
status: accepted
---
## Context

decision-18 builds ZETA/ASL (gemSpec_Krypt chapter 7) in zero-lab. ASL is the VAU protocol with ML-KEM-768 in place of Kyber768 and its own paths, headers and field names; the spike (TASK-339, doc-5) showed it as a profile beside VAU in go/epa/vau. TASK-347 asked where it lives: (a) a profile in go/epa/vau, (b) a protocol package that VAU and ASL both use, (c) a module go/asl.

Two facts weigh against (a). go/epa is also a command and requires cobra, yaml and godotenv; a ZETA server such as zeta-pdp-go should not take them in to speak ASL (decision-13). And an ASL server needs the handshake as a unit without the HTTP client, which go/epa/vau does not offer (doc-8).

## Decision

ZETA/ASL is a module of its own, `go/asl`: the handshake, the channel and the messages, client and server, without a listener and with thin HTTP adapters (doc-9 R4). It requires the standard library and the strict CBOR of go/epa/vau's codec, nothing of go/epa.

go/asl's protocol core takes a profile, and ePA's VAU profile stays in go/epa: go/epa moves its VAU onto go/asl's core with its profile in go/epa, unchanged on the wire.

Amended 2026-12-05 by the maintainer: Go is the server, Rust the client. go/asl carries the server, and a client only as far as its tests and go/epa's VAU need one; the client for deployments is a Rust crate, a sans-I/O core whose host owns the transport. One task carries all three parts (TASK-456, which took in TASK-501).

## Consequences

- ZETA servers and clients import go/asl alone; go/epa's command dependencies stay out of their builds.
- ePA's VAU stays unchanged on the wire through the move, shown by go/epa's tests and a live ePA connect.
- Until the move the protocol core exists twice, go/epa/vau and go/asl; TASK-456 removes the duplicate.
- The protocol exists in two languages, Go and Rust; a shared vector corpus (spec/asl) and an interop matrix with libasl keep them in step.
- go/asl gets its AGENTS.md row, its fuzz targets and its place in the base-library checks of go/Justfile when it is created.

## Amendment 2026-12-05: only the Rust client

The maintainer: the new zeta-authserver already carries ASL. zero-lab therefore builds no ASL server and no module go/asl, and go/epa's VAU stays as it is. What remains is the ASL client in Rust, a sans-I/O core in a crate of its own (TASK-502). TASK-456 and TASK-501 are archived. The sections above describe the structure that was decided before this amendment and is not built.
