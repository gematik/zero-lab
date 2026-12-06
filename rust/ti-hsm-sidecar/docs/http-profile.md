# HTTP profile of the HSM proxy interface

`ti-hsm-pkcs11-sidecar` serves gematik's HSM proxy interface (gemSpec_ZETA A_28829,
`gematik.zetaguard.hsmproxy.v1.HsmProxyService` in [`proto/`](../proto)) in the HTTP mapping
the proto itself declares with `google.api.http` annotations, as a gRPC transcoder serves it,
with no gRPC server in the sidecar. The annotations fix the methods, the paths and the
messages; the rules below fix what they leave open, so that a client written from this page
and the proto needs nothing else. Each rule has a test named after it (`hp_N_…`, in
`src/transport/http/` and `src/keys_file.rs`; HP-9 in `tests/tcp_pkcs11.rs`).

A transport of the interface over gRPC, to an HSM proxy that serves it, is
ti-hsm-proxy-sidecar's (TASK-512), not this one's.

## HP-1 Operations

| Method and path | RPC | Request body | Response |
|---|---|---|---|
| `POST /v1/sign` | `Sign` | `SignRequest` | `SignResponse` |
| `GET /v1/keys/{key_id}` | `GetPublicKey` | none | `GetPublicKeyResponse` |
| `POST /v1/encrypt` | `Encrypt` | `EncryptRequest` | `EncryptResponse` |
| `POST /v1/decrypt` | `Decrypt` | `DecryptRequest` | `DecryptResponse` |
| `GET /v1/certs/{key_id}` | `GetCertificate` | none | `GetCertificateResponse` |
| `GET /v1/health` | `HealthCheck` | none | `HealthCheckResponse` |

Any other method and path, `HEAD` included, is `NOT_FOUND`.

## HP-2 JSON

Bodies are proto3's JSON mapping of the messages:

- Field names are written in lowerCamelCase (`keyId`, `associatedData`) and read in either
  that form or the proto's (`key_id`).
- `bytes` are written in standard base64 with padding, and read in standard or URL-safe
  base64, padded or not; where padding is given it is exact.
- Enums are written by name and read by name or by number. A number the proto does not name
  is read, and the operation refuses it.
- A field at its default is not written; a field missing or `null` is read as its default.

## HP-3 What a body may hold

A body is one JSON object of the request's message and nothing after it. An unknown field, a
field twice (in either name), an enum name the proto does not define, a value of the wrong
JSON type, bytes that are not base64 and a body that is not one object are
`INVALID_ARGUMENT`. The message of a refusal names the operation, the key and, for a body,
the line and column; it never repeats a value of the request.

## HP-4 Errors

A refusal is a `google.rpc.Status` as JSON, `{"code": 3, "message": "…"}`, with no
`details`. Its HTTP status is the one `google/rpc/code.proto` maps the code to:

| Code | HTTP | When |
|---|---|---|
| `INVALID_ARGUMENT` 3 | 400 | the request is not one the operation takes (HP-3, HP-5, HP-6), an input of the wrong length, an algorithm left unspecified or not defined, an authentication tag that does not hold |
| `NOT_FOUND` 5 | 404 | no such operation (HP-1), key or certificate |
| `PERMISSION_DENIED` 7 | 403 | the caller may not use the key (HP-9) |
| `RESOURCE_EXHAUSTED` 8 | 429 | a body over the limit (HP-7) |
| `FAILED_PRECONDITION` 9 | 400 | the key exists but is not for this operation |
| `UNIMPLEMENTED` 12 | 501 | an algorithm of the interface the sidecar does not offer |
| `INTERNAL` 13 | 500 | the sidecar or the token did what it should not |
| `UNAVAILABLE` 14 | 503 | every session busy, the token away, or the sidecar ending (HP-10) |
| `UNAUTHENTICATED` 16 | 401 | over mTLS, no client certificate of the allowlist (HP-9) |

## HP-5 key_id

A `key_id` is 1 to 128 of RFC 3986's unreserved characters: `A-Z a-z 0-9 - . _ ~`. It is a
path segment of HP-1, and implementations differ in how they decode an escaped one, so none
is decoded: a `key_id` of other characters, in a path or a body, is `INVALID_ARGUMENT`, and
the keys file refuses one at start. A path with a further `/` after the `key_id` is
`NOT_FOUND`.

## HP-6 Headers and the query

- A request with a body sends `Content-Type: application/json`; the one parameter taken is
  `charset=utf-8`. Anything else is `INVALID_ARGUMENT`.
- A `GET` has no body; one with a body is `INVALID_ARGUMENT`.
- No operation takes query parameters: a query is `INVALID_ARGUMENT`.
- Every response is `Content-Type: application/json` and `Cache-Control: no-store`.

## HP-7 Limits

- A request body is at most 64 KiB: two inputs of `MAX_DATA_LEN` (16 KiB) in base64 and the
  other fields. A longer one is `RESOURCE_EXHAUSTED`, and an input over `MAX_DATA_LEN`
  within it `INVALID_ARGUMENT`.
- A request's head is at most 16 KiB; a longer one is answered `431` and the connection
  closed.
- A client has 10 s to send a request's head, and then 10 s for its body.

## HP-8 Health

`GET /v1/health` answers `200` with a `HealthCheckResponse`: `status` `SERVING` or
`NOT_SERVING`, `version` and `hsmInfo`. It reads the state the background check keeps and
never asks the token, so it answers within a probe's timeout while the token hangs; it needs
no client certificate. `ti-hsm-pkcs11-sidecar health ready` exits 0 on `SERVING`, `health
live` on any answer.

## HP-9 Callers

Over mTLS every operation but health needs a client certificate that names an identity of
the allowlist (`HSM_SIDECAR_LISTEN_TLS_PEER_NAME`), else `UNAUTHENTICATED`. A key whose
entry in the keys file names its `callers` (A_28830) is refused to any other with
`PERMISSION_DENIED`. On a Unix socket and in accepted plaintext the deployment decides who
calls (servers.md rule 29).

## HP-10 Connections and the end

HTTP/1.1 with keep-alive; no HTTP/2. On SIGTERM the sidecar turns `NOT_SERVING` and keeps
its listener open: health answers `NOT_SERVING`, every other operation `UNAVAILABLE`, and
the operations in flight are answered. Once none is left the listener closes, each open
connection ends after its response in progress, and those still open after 5 s are
dropped.
