---
id: TASK-450
title: >-
  go/hsmproxy: a Go client of gematik's HSM proxy interface: Unwrap, Wrap and a
  crypto.Signer
status: Done
assignee: []
created_date: '2026-11-27 12:30'
updated_date: '2026-12-04 20:00'
labels:
  - go
  - security
  - keys
dependencies: []
priority: medium
ordinal: 458000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Found by zeta-authserver-go TASK-141 (2026-11-27): the authorization server is to unwrap its keychain (kv.Unwrapper) and sign its tokens (crypto.Signer) through the HSM proxy (gemSpec_ZETA V2.0.0_CC A_28826, A_28863, A_28829), and zeta-admin-tools to wrap new keychain entries through it. Both are Go; the sidecar is rust/ti-hsm-proxy (TASK-389). One client serves both.

- Methods whose shapes are the consumers' small interfaces, so that nothing imports another for them: Unwrap(ctx, kekID string, iv, ciphertext, tag, associatedData []byte) ([]byte, error) is kv.Unwrapper (Decrypt); Wrap(ctx, kekID string, plaintext, associatedData []byte) (iv, ciphertext, tag []byte, err error) is Encrypt; Signer(ctx, keyID) returns a crypto.Signer over GetPublicKey and Sign (digest with algorithm NONE, P1363 returned as ASN.1 DER as crypto.Signer has it); a health probe.
- Transport of servers.md rule 29: a Unix socket, TCP with TLS or mTLS (A_28830: components authenticated by mTLS), plaintext only where the operator accepts it.
- Generated protobuf/gRPC code is allowed (it carries no licence header); the dependency it brings is weighed against gRPC over net/http by hand (HTTP/2 over the socket with Transport.Protocols, the six messages with protowire), since it lands in every binary that imports the module.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Unwrap, Wrap and Signer against rust/ti-hsm-proxy in its simulator mode, in CI, with associated data and a key_id of A_28831's scheme
- [x] #2 A value of the client's type is a kv.Unwrapper and its Signer a crypto.Signer, shown by a compile-time assertion in a test, without the module importing kv
- [x] #3 Unix socket, TLS, mTLS and accepted plaintext as rule 29 has them; a refusal of the proxy is an error naming the operation and key_id, never the data
<!-- AC:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
2026-12-04: dependency decided by the maintainer: google.golang.org/grpc (with protobuf and the genproto modules the contract imports), not gRPC by hand over net/http; reason in go/docs/design.md section 8. Code generated from rust/ti-hsm-proxy/proto with buf v1.76.0, protoc-gen-go v1.36.12, protoc-gen-go-grpc v1.6.2 (go/hsmproxy/buf.gen.yaml) into internal/pb, excluded in .dependencyLicenses and from modernize like the fiat code. #1: just hsmproxy-sidecar-test (gated, SoftHSM2) passes against the sidecar's simulator mode over its Unix socket. #2: compile-time assertions against restated kv shapes, no kv import. #3: Unix, loopback plaintext, accepted plaintext, TLS, mTLS with PERMISSION_DENIED as Error naming operation and key_id; signatures verified before they are returned; FuzzFromP1363.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
go/hsmproxy v0.1.0: Wrap/Unwrap in the shapes of kv's Wrapper/Unwrapper, a crypto.Signer whose signatures are verified before they are returned, Health; Unix socket, TLS, mTLS and accepted plaintext (rule 29); errors name operation and key_id, never data. google.golang.org/grpc by the maintainer's decision, code generated into internal/pb with pinned tools. Gated: just hsmproxy-sidecar-test against rust/ti-hsm-proxy's simulator mode. Merged to main, tagged go/hsmproxy/v0.1.0.
<!-- SECTION:FINAL_SUMMARY:END -->
