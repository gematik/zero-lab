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

Where it can be done without a second implementation, go/asl is written so that the protocol core takes a profile, and ePA's VAU profile stays in go/epa: go/epa later moves its VAU onto go/asl's core with its profile in go/epa (TASK-501). Until then go/epa/vau is unchanged; that migration is not part of the ASL implementation (TASK-456).

## Consequences

- ZETA servers and clients import go/asl alone; go/epa's command dependencies stay out of their builds.
- The ASL implementation does not touch ePA on the wire (TASK-456 #11 holds trivially until TASK-501).
- Until TASK-501 the protocol core exists twice, go/epa/vau and go/asl; the duplicate is named and has its task.
- go/asl gets its AGENTS.md row, its fuzz targets and its place in the base-library checks of go/Justfile when it is created.
