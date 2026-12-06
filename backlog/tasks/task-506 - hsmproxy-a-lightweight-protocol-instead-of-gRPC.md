---
id: TASK-506
title: 'go/hsm: the client of either HSM sidecar over HTTP, replacing go/hsmproxy'
status: To Do
assignee: []
created_date: '2026-12-05 16:05'
updated_date: '2026-12-06 09:32'
labels:
  - hsmproxy
  - dependencies
dependencies:
  - TASK-511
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

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-06, research. The lightweight protocol is the one gematik's contract already declares: hsm-proxy.proto annotates every RPC with google.api.http (POST /v1/sign, GET /v1/keys/{key_id}, POST /v1/encrypt, POST /v1/decrypt, GET /v1/certs/{key_id}, GET /v1/health), bodies in proto3's JSON mapping (lowerCamelCase names, key_id accepted; bytes base64; enums by name; defaults omitted), errors as google.rpc.Status JSON (status.proto is imported for it). No protocol of our own: Go with net/http and encoding/json/v2 only, over the same transports (Unix socket through DialContext, TLS, mTLS, accepted plaintext).
OTel: the condition holds. go/otlp already exports over OTLP/HTTP JSON on the standard library, and otelcol-contrib received it in TASK-497's test; the collector's otlp receiver takes application/json on :4318.
Spec: gemSpec_ZETA 1.3.2 A_28829 (unchanged in the 2.0.0_CC draft): the ZETA Guard HSM Proxy MUSS the interface of hsm-proxy.proto; chapter 5.15 says informatively that components talk to it over gRPC. gematik's Java provider and ngx_pep's ossl_hsm speak gRPC. A proxy that drops gRPC is no longer an A_28829 HSM proxy for them.
ti-hsm-proxy: the core HsmProxy has no transport, so an HTTP front is a thin layer; hyper 1.13 and hyper-util are already in the lock through tonic, serde_json is a direct dependency; hyper becomes a direct one (approval).

2026-12-06, maintainer: new production servers talk HTTP only, preferably over a Unix socket, to a sidecar. ti-hsm-proxy becomes ti-hsm-sidecar. Beside PKCS#11 the sidecar gets a second backend, an elder HSM proxy over gRPC (the ZETA 1.3 and 2.0 proxies, gematik's simulator as is); gRPC stays in the sidecar only. The gRPC backend may be a second image. This replaces a separate bridge (Envoy or a Go command).

2026-12-06, the proto's HTTP mapping as the API. Usable: the referenced artifact (upstream main identical to our pin 49f10d8) declares it for every RPC, its comment names it 'REST/JSON Transcoding'; all six RPCs are unary, no metadata, no streams, so each maps whole. Defined by HttpRule and proto3's JSON mapping: verbs, paths, bodies, names (lowerCamelCase written, both forms read), bytes as base64, enums by name, defaults omitted. Not defined, to be fixed in our profile as transcoders (Envoy, grpc-gateway) do it, so that one in front of any gRPC proxy stays compatible: errors as google.rpc.Status JSON with the HTTP status from google.rpc.Code (FAILED_PRECONDITION and INVALID_ARGUMENT are both 400, so the client reads code); key_id restricted to unreserved characters, since transcoders differ on %2F in a single segment (A_28831's scheme fits); /v1/health answers 200 with its status in the body; unknown fields refused; content type application/json; size limits. Spec stance: A_28829 names the proto, chapter 5.15 informatively says gRPC; no AFO asks for or forbids the mapping and no ZETA client uses it, so toward gematik's clients the elder (gRPC) stays the interface, and the HTTP side is between our servers and our sidecar inside the pod. A_28830 asks that callers can be told apart by mTLS: on a Unix socket the socket's permissions and the peer's credentials do it inside the pod; mTLS remains for TCP. A_28816 (minimal TCB) favours HTTP/1.1 and JSON over HTTP/2 and protobuf.

2026-12-06, maintainer: no gRPC server in our sidecars; gematik's clients (Java provider, ossl_hsm) use gematik's HSM proxy and simulator. Two sidecars: ti-hsm-sidecar (HTTP in, PKCS#11 out) and zeta-hsm-proxy-sidecar (HTTP in, an elder gRPC HSM proxy out). Go or Rust for the gRPC client under review.

2026-12-06, maintainer: Rust for the gRPC client (TASK-512); images ti-hsm-pkcs11-sidecar and ti-hsm-proxy-sidecar (TASK-511); simulation tidied in TASK-513. The Go client is renamed, as a client of either sidecar; name proposed: go/hsm (package hsm), pending the maintainer.

2026-12-06, maintainer: the name is go/hsm (package hsm); go/hsmproxy gets a last release marked deprecated, pointing to go/hsm.
<!-- SECTION:NOTES:END -->
