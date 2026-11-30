---
id: doc-9
title: 'ZETA/ASL: implementation brief'
type: specification
created_date: '2026-11-30T20:21:00Z'
---

Brief for whoever implements ZETA/ASL in zero-lab, written 2026-11-30. It needs no other context than the files it
names. Where it lives is TASK-347's decision and comes first; everything below holds for each of its options.

## What is decided and what is not

- **Decided (decision-18):** ASL is implemented in zero-lab, in Go, on the standard library: `crypto/mlkem`,
  `crypto/ecdh`, `crypto/hkdf`, `crypto/aes`, `crypto/cipher`, `crypto/sha256`, `crypto/rand`. CBOR is
  `github.com/fxamacker/cbor/v2` with the strict options of `go/epa/vau/codec.go`. No circl, no cgo, no binding to
  gematik's libasl (doc-8 says why).
- **Decided (TASK-342):** verification of the server's signed keys is a mode, off, warn or enforce, and only
  enforce with a verifier refuses a handshake.
- **Not decided (TASK-347):** the package. Do not start before its decision exists.

## What exists

| Where | What | Use |
|---|---|---|
| `go/epa/vau` on main | the VAU client, a test `Server`, strict CBOR, bounded reads, the A_24624 key checks, fuzz and hostile tests | the base; ASL is the same protocol with another KEM and other names |
| branch `spike/asl-stdlib` (not merged), `go/epa/vau/profile.go` | `ProfileASL` beside `ProfileVAU`: paths, header names, field names, IV byte order, KEM | take the profile's values, not the branch: it also carries an own CBOR codec that decision-18 left out |
| same branch, `server_errors.go` | the nine protocol errors with status, code and the specification's text | take as is |
| same branch, `asl_test.go`, `asl_codec_test.go` | own client against own server, vectors of libasl | port the tests |
| `go/epa/vau/testdata/libasl/*.cbor` on main | M1 to M4 and signed keys as libasl writes them | codec and fuzz seeds |
| doc-5 | the spike's result and its open points | read first |
| doc-8 | review of libasl against `go/epa/vau`, with a reproduction | the defects not to repeat |
| `<zeta>/ngx_pep/libasl`, `<zeta>/ngx_pep/src/asl.rs` | gematik's reference, in Rust | the interop peer; read it for behaviour, do not copy its structure |

The requirement numbers below are those the spike and libasl cite from gemSpec_Krypt 2.51.0 chapter 7 and
gemSpec_ZETA; they were not checked against the specification for this brief. Read the requirement before a test
is named after it.

## The protocol

All of this is the same in libasl and in `go/epa/vau` unless a line says otherwise; both were read for it.

**Handshake.** CBOR maps with text keys; `MessageType` is checked on every message.

1. Client → `POST /ASL`, `Content-Type: application/cbor`, M1:
   `{MessageType: "M1", ECDH_PK: {crv: "P-256", x: 32 bytes, y: 32 bytes}, "ML-KEM-768_PK": 1184 bytes}`. Both keys
   are fresh for every handshake.
2. Server: a fresh P-256 key, `ecdh_ss` = the x coordinate of the ECDH result (32 bytes); ML-KEM-768 encapsulation
   to the client's key, `kem_ss` (32 bytes), ciphertext 1088 bytes. `ss_e = ecdh_ss ‖ kem_ss`.
   `K1_c2s ‖ K1_s2c = HKDF-SHA256(ikm = ss_e, salt = none, info = empty, 64 bytes)`.
3. Server → 200, header `ZETA-ASL-CID: /ASL/<id>`, M2:
   `{MessageType: "M2", ECDH_ct: {crv, x, y}, "ML-KEM-768_ct": 1088 bytes, AEAD_ct}`. `AEAD_ct` is the signed keys
   under `K1_s2c`. `ECDH_ct` is the server's fresh public key, despite its name.
4. Signed keys:
   `{signed_pub_keys: bytes, "signature-ES256": bytes, cert_hash: 32 bytes, cdv: uint, ocsp_response: bytes}`, where
   `signed_pub_keys` is the CBOR of `{ECDH_PK, "ML-KEM-768_PK", iat, exp, comment}`, the server's static keys.
   `cert_hash` is the SHA-256 of the signer certificate; `GET /CertData.<hex cert_hash>-<cdv>` returns
   `{cert, ca, rca_chain: [..]}`, DER each.
5. Client: decapsulates both to `ss_e`, opens `AEAD_ct`, checks the signed keys (below), encapsulates to the
   server's static keys: `ss_s = ecdh_ss2 ‖ kem_ss2`.
   `HKDF-SHA256(ikm = ss_e ‖ ss_s, salt = none, info = empty, 160 bytes)` =
   `K2_c2s_key_confirmation ‖ K2_c2s_app_data ‖ K2_s2c_key_confirmation ‖ K2_s2c_app_data ‖ KeyID`, 32 bytes each.
6. Client → `POST <CID>`, `application/cbor`, M3: `{MessageType: "M3", AEAD_ct, AEAD_ct_key_confirmation}`.
   `AEAD_ct` = `{ECDH_ct, "ML-KEM-768_ct", ERP: false, ESO: false}` under `K1_c2s`.
   `AEAD_ct_key_confirmation` = `SHA-256(M1 ‖ M2 ‖ M3.AEAD_ct)` under `K2_c2s_key_confirmation`. M1 and M2 are the
   bytes as sent and received, never re-encoded.
7. Server: opens `AEAD_ct`, refuses `ERP` or `ESO` true, decapsulates with its static keys, derives K2, opens the
   key confirmation and compares the hash. Answers M4: `{MessageType: "M4", AEAD_ct_key_confirmation}` =
   `SHA-256(M1 ‖ M2 ‖ M3)` over the whole M3 as received, under `K2_s2c_key_confirmation`. The client compares.

**AEAD in the handshake.** AES-256-GCM, no associated data, `IV (12 random bytes) ‖ ciphertext ‖ tag (16)`.

**Records.** `POST <CID>`, `application/octet-stream`, both ways:
`header (43) ‖ IV (12) ‖ ciphertext ‖ tag (16)`, at least 72 bytes (A_26928).

- Header: version `0x02`; environment `0x01` PU, `0x00` nonPU; `0x01` request, `0x02` response; the request
  counter, 8 bytes big-endian; `KeyID`, 32 bytes. The header is the associated data.
- IV: 4 random bytes, then the sender's encryption counter for that key, 8 bytes big-endian, first value 1
  (A_26927; the byte order is libasl's).
- Key: `K2_c2s_app_data` for requests, `K2_s2c_app_data` for responses.
- The response repeats the request's counter, and the client refuses another (A_26931).
- The plaintext is one HTTP/1.1 request or response.

**Errors (A_26924).** CBOR `{MessageType: "Error", ErrorCode, ErrorMessage}`:

| Code | Status | Text | When |
|---|---|---|---|
| 1 | 400 | Decoding Error | CBOR does not decode |
| 2 | 400 | Missing Parameters | a field is missing, `ERP`/`ESO` set |
| 3 | 403 | GCM returns FAIL | an AEAD does not open |
| 4 | 403 | PU/nonPU Failure | the environment byte is not the server's |
| 5 | 403 | Transscript Error | the transcript hashes differ |
| 6 | 400 | bad format: extended ciphertext | record shorter than 72 bytes, wrong version |
| 7 | 403 | is not a request | the direction byte is not request |
| 8 | 403 | unknow KeyID | the KeyID is not the channel's |
| 9 | 403 | unknown CID | no such channel, or its handshake or session is over |

libasl adds codes 100 to 104 of its own (key signature, bad request, internal, illegal tracing, session expired);
a client must take any code.

**Other.** `ZETA-ASL-nonPU-Tracing` (A_26942) carries `base64(K2_c2s_app_data) base64(K2_s2c_app_data)` outside
production; a production server refuses a request that has it with 403. libasl ends a session 24 hours after the
handshake; ngx_pep makes that and the lifetime of an unfinished handshake configuration.

## Requirements

Each has the test that proves it. R1 to R9 are the defects doc-8 found in libasl or the gaps it found in
`go/epa/vau`.

- **R1 No panic on a peer's bytes.** Every length a peer chooses is checked and answered with the error of the
  table. Tests, for client and server: key confirmation of 27, 59 and 61 bytes; `AEAD_ct` of 0, 5 and 27 bytes;
  `x` or `y` not 32 bytes; ML-KEM key not 1184 and ciphertext not 1088 bytes; a record of 71 bytes.
- **R2 Keys are validated.** The ML-KEM encapsulation key through `mlkem.NewEncapsulationKey768`, the P-256 point
  through `ecdh.P256().NewPublicKey`, and `crv` must be `P-256` (`go/epa/vau/ecdh.go` ignores it today). Tests: an
  ML-KEM key of `0xff` bytes, a point not on the curve, `crv: "P-384"`.
- **R3 Randomness from `crypto/rand` at each use.** No generator state of the package's own.
- **R4 The handshake is a unit without I/O.** Bytes and time in, bytes, state and a verdict out: no HTTP client, no
  `slog`, no `time.Now` inside it ([architecture](../../docs/architecture.md#isolated-ti-functions)). The HTTP
  client and the HTTP handler are thin adapters around it. `go/epa/vau` has the handshake inside
  `OpenChannelContext` today; the server needs it without a client. Test: client unit against server unit in one
  process, no listener.
- **R5 The checks of the signed keys are the unit's (A_26938).** As `runKeyChecks` in
  `go/epa/vau/key_exchange.go` does for A_24624: `exp` after now, `cert_hash`, the stapled OCSP response (good, at
  most 24 hours, the CertData CA issued the certificate), chain, signature, the certificate's role and
  environment. The role OID of an ASL certificate is not the VAU's; take it from A_26938. One test per check.
  ngx_pep signs with OpenSSL, which writes the ES256 signature as DER, where libasl's own `sign` writes `r ‖ s`;
  the verifier reports which it found (`Verdict.SignatureFormat`, from `go/epa/ti/verifier.go`). Whether it
  accepts both was not checked for this brief: a test covers each, and the one that fails is fixed.
- **R6 The channel owns its counters.** Not copyable, not supplied by the caller, safe for concurrent use. The
  server's encryption counter for a session is taken atomically in the store the session lives in. Test:
  concurrent responses of one session never repeat an IV.
- **R7 Secrets are wiped and do not print.** `ss_e`, `ss_s`, K1, the key confirmation keys and the HKDF output are
  cleared when the handshake ends or fails; types that hold keys have no exported fields with them and no
  `String`/`GoString` that shows them. `go/epa/vau` clears only the KDF input.
- **R8 CBOR strictly, bodies bounded.** `decMode` and `readBounded` of `go/epa/vau/codec.go`. Unknown keys only in
  the signed keys' inner map and in errors, as there. libasl writes `ocsp_response: null`, which is accepted as
  absent (`SignedPublicVAUKeys.UnmarshalCBOR`).
- **R9 The server stores little per handshake and for a short time.** Per unfinished handshake a bounded state
  (the running SHA-256 of M1 ‖ M2 or the two bounded messages, and `ss_e`), with a lifetime of seconds to a few
  minutes, a limit on their number and no way for an M3 to end an established session. Test: M3 on an established
  CID leaves the session usable.
- **R10 Errors to the peer are the table's.** Code and fixed text, nothing of the input or of an internal error.
  Errors the package returns to its caller do not quote the peer either (`decodeError`).
- **R11 The environment is configuration.** A PU server refuses nonPU records and the tracing header; a PU client
  never sends the header. `go/epa/vau/server.go` fixes nonPU today.
- **R12 No key material by default.** A server without configured keys does not serve the profile; there is no
  zero value or default that holds a key.
- **R13 Requests inside a channel.** The client refuses an inner request without a known length (`checkFraming`).
  A server that relays the inner request sets `Host`, `Content-Length`, `Transfer-Encoding` and the forwarding
  headers itself and resolves the target only against its own origin; `ngx_pep/src/asl.rs` (`join_path`, the
  header list in `handle_subrequest`) shows each case and why.
- **R14 Fuzzed.** A fuzz target for every decoder of a peer's bytes: M1 to M4, the inner M3, the signed keys, the
  CertData, the error, the record header; seeds from `testdata/libasl`.
- **R15 A server follows [servers](../../docs/design/servers.md).** Channel state in the shared store, not in the
  replica's memory, and encrypted there (rules 3 and 5).

## Interop

- Decode every file of `testdata/libasl` and re-encode the handshake against them where the keys are known.
- Both directions against libasl, offline: own client ↔ libasl server, libasl client ↔ own server. The spike had a
  harness for this (doc-5); it is not on the branch's `go/epa/vau`, so it is rebuilt: a small Rust binary on
  `asl = { path = "<zeta>/ngx_pep/libasl" }` that reads and writes the messages as files. It is a test tool outside
  the Go modules, not a dependency.
- libasl panics on the lengths of R1 (doc-8, findings 1 and 2). Do not send them to a shared ngx_pep instance.

## Not part of this

- Changes to ePA VAU's behaviour on the wire. Where code is shared with `go/epa/vau`, its tests and a live ePA
  connect still pass.
- The defects of libasl and ngx_pep themselves; they belong to that repository.
- A Rust core for ASL. If one is wanted later: `p256`, `aes-gcm`, `sha2`, `zeroize` and `subtle` are in the
  workspace, `ml-kem`, `hkdf` and a CBOR crate are not and need the evaluation of
  [dependencies](../../docs/conventions/dependencies.md).

## Done when

`just check` passes in `go/`, every requirement has its test, the fuzz targets run in the module's fuzz recipe, the
two interop directions pass, and `AGENTS.md` has the row of a new unit if TASK-347 created one.
