---
id: doc-8
title: 'Review: gematik libasl (ngx_pep) against go/epa/vau, input for ZETA/ASL'
type: other
created_date: '2026-11-30T20:17:00Z'
---

Review of 2026-11-30, input for TASK-347. Reviewed: gematik's `libasl` (Rust, crate `asl`) as it ships in ngx_pep
2.0.2 (commit 78b206e), its use in ngx_pep (`src/asl.rs`, `src/asl_keys.rs`, `src/session_cache.rs`,
`src/client/asl.rs`), and the non-test files of `go/epa/vau` on main. Findings 1, 2 and 4 are reproduced by the
test below; the others are read from the code and from the sources of the locked dependencies (rand 0.10.2,
libcrux-kem 0.0.8, libcrux-ecdh 0.0.7, libcrux-ml-kem 0.0.9). Nothing was reported to the ngx_pep maintainers yet.

## Verdict

libasl implements the protocol correctly, and its wire format agrees with ours apart from the KEM. It is not a base
for the ASL of zero-lab: a peer can make it panic, its randomness is not safe under nginx's fork, and it has
almost none of the input hardening `go/epa/vau` has. It falls short of criteria 1, 4, 5, 8 and 9 of
[principles](../../docs/principles.md). decision-18 (ASL is implemented in zero-lab) stands; the list under "What
the ASL implementation takes from this" is what TASK-347 and the implementation task should carry over.

## Findings in libasl

### High

1. **A peer's M3 aborts the nginx worker.** `decrypt_handshake` asserts `out.len() == crypt.len() - 28`
   (`libasl/src/util.rs:243`), and `finish_handshake` passes a fixed 32-byte buffer (`server.rs:185`). An otherwise
   valid M3 whose `AEAD_ct_key_confirmation` is at least 28 bytes and not 60 panics; the sender only needs to be a
   client, since K1 is its own. A panic in the module aborts the worker. The existing test
   `short_m3_doesnt_panic_in_handshake` covers only the case below 28 bytes.
2. **The client panics the same way.** An M4 whose key confirmation is not 60 bytes (`client.rs:187`), or an M2 whose
   `AEAD_ct` is shorter than 28 bytes (`client.rs:124`, unchecked subtraction, "capacity overflow").
3. **The RNG state is inherited across fork.** All randomness comes from a thread-local `rand::rng()`
   (`util.rs:47`). ngx_pep first uses it in the master (`shared_zone_init` → `create_asl_config` →
   `generate_asl_keys`), and `ngx_http_pep_init_worker` does not reseed; rand 0.10 documents that `ThreadRng` is not
   reseeded on fork and reseeds only after 64 kB of output.
   - Every worker starts from the same stream, and so does every respawned worker, including one respawned after
     finding 1, and every worker of a reload (the zone is kept, so the master draws nothing new).
   - Workers therefore repeat the ephemeral ECDH scalar, the ML-KEM encapsulation randomness and the handshake IVs.
     A client recovers the ML-KEM randomness from its own handshake and computes the ML-KEM half of another client's
     `ss_e`.
   - K2 is not broken by this: it also takes `ss_s`, the client's encapsulation to the static keys. The ephemeral
     exchange loses its post-quantum half.
   - `AslKeys::sign` (`keys.rs:81`) takes its ECDSA nonce from the same RNG. ngx_pep signs with OpenSSL instead; a
     host that calls it after a fork risks a repeated nonce and with it the signing key.

### Medium

4. **ML-KEM public keys are not validated.** `derive_handshake_material` builds the key with
   `MlKemPublicKey::from` and encapsulates without `mlkem768::validate_public_key` (FIPS 203 7.2, modulus check);
   the server accepts an M1 whose key is all `0xff`. P-256 points are validated (`p256_derive`), so the static key
   is not open to an invalid-curve attack.
5. **Private keys behind `Default`.** `PrivateKeys::default()` (`model.rs:114`) returns fixed ECDH and ML-KEM
   private keys, those of the test vectors, and `Config::default()` pairs them with `Environment::Production`.
   ngx_pep uses this as "ASL disabled" through `is_default()` (`cdv == 0`); that one check is all that keeps them
   out of service.
6. **No trust decision in the core.** `continue_handshake` takes `verify: impl Fn(&SignedAslKeys) -> bool`.
   libasl checks neither `exp`/`iat` nor chain, OCSP response, certificate role or environment (A_26938), and the
   client does not check the `MessageType` of M2 and M4. Its only caller, ngx_pep's `src/client/asl.rs`, passes
   `|_| true` (with a TODO) and fixed client keys; that file looks like test tooling.
7. **Nonce uniqueness is the caller's.** `SessionState` is `Copy` with a public `enc_ctr`, and `encrypt_response`
   takes it by shared reference. ngx_pep's cache increments atomically, so it holds there; two calls with one state
   leave 32 random bits between the caller and a repeated AES-GCM nonce.
8. **Secrets are neither wiped nor hidden.** No zeroize; `HandshakeState` (`ss_e`) and both `SessionState` types
   derive `Debug` with the keys.
9. **CBOR is decoded leniently and without bounds.** `serde_cbor` is archived (RUSTSEC-2021-0127). Unknown fields
   are accepted, so an M1 padded up to the body limit is stored whole, as the transcript, in the shared zone for
   every handshake. No fuzz target.

### Low

10. **Error text reaches the peer.** `to_response` sends `self.to_string()`, which for `DecodingError` and
    `InternalError` holds serde_cbor's and internal `anyhow` messages.
11. **Requests can be replayed inside a session.** The server echoes the request counter and does not ask it to
    grow. Whether gemSpec_Krypt asks for that was not checked; hardening.

## Comparison with go/epa/vau

The same in both: HKDF-SHA256 with zero salt (nil in Go) and empty info, AES-256-GCM with the IV in front, the
43-byte header, the IV of 4 random bytes and the 8-byte big-endian counter, both transcript hashes. Apart from the
KEM they differ on the wire in the field names (`ML-KEM-768_*`, `Kyber768_*`), `ZETA-ASL-CID` and `VAU-CID`, `/ASL`
and `/VAU`, and in libasl writing `ocsp_response` as null or empty.

| Aspect | libasl | go/epa/vau |
|---|---|---|
| KEM | ML-KEM-768 shared secret as is | Kyber v3.02 KDF on `crypto/mlkem` (decision-18) |
| KEM public key check | missing | `mlkem.NewEncapsulationKey768` |
| Wrong lengths | panic | error |
| CBOR | lenient, unbounded, archived crate | strict: duplicates, unknown fields, tags and null refused; nesting, sizes and bodies bounded |
| Fuzz and hostile tests | none | `codec_fuzz_test.go`, `hostile_test.go` |
| Server keys | the caller's callback, bool | A_24624: exp, cert_hash, stapled OCSP, chain, signature, profile, environment (TASK-342) |
| Clock | `SystemTime::now()` in the core | `ChannelConfig.Now` |
| Peer's text in errors | passed on | not quoted |
| Secrets wiped | no | the KDF input only |

Gaps of `go/epa/vau` seen on the way, none of them a task yet:

- The handshake lives in the HTTP client and logs through `slog`; it is not the isolated unit
  [architecture](../../docs/architecture.md#isolated-ti-functions) asks for. An ASL server needs the handshake
  without a client.
- `ECDHData.PublicKey` ignores `crv` and left-pads short coordinates; `Encapsulate` returns the peer's `crv`.
- K1, K2 and the shared secrets are not wiped; only the KDF input is.
- `Server` (tests only) writes `channels` without a lock, fixes the environment to nonPU and writes the IV counter
  little-endian where the client writes big-endian (TASK-346 settled the client).

That enforce without a verifier only warns (`key_exchange.go:462`) is not a gap: TASK-342 and decision-18 decided it.

## What the ASL implementation takes from this

- Every length a peer chooses is checked and answered with an error; no assert, index or subtraction on it. Tests:
  key confirmation of 59 and 61 bytes, `AEAD_ct` below 28 bytes, in M2, M3 and M4.
- Randomness comes from the operating system or the crypto backend per call, never from a state a fork copies.
- The ML-KEM encapsulation key is validated before use (`crypto/mlkem` does; in Rust the check is the caller's with
  libcrux).
- No key material behind a default value; a server without keys does not start the profile.
- The checks of A_26938 are part of the unit, with the clock as a parameter; the host supplies only the anchors
  and the transport.
- The session's counters are owned by the unit: no copyable state, no caller-supplied counter.
- Secrets are wiped and have no `Debug`/`String` form.
- CBOR is decoded as strictly as `go/epa/vau` does, with bounded bodies; what the server stores per handshake is
  bounded (a transcript hash state, not the messages).
- Errors to the peer carry the code of the specification and fixed text.
- Dependencies: the Go standard library (decision-18). A Rust core would take `p256`, `aes-gcm`, `sha2`, `zeroize`
  and `subtle`, which the workspace has, and `ml-kem` and `hkdf`, which it has not; no CBOR crate is in the
  workspace, so that needs its own evaluation. libcrux is at 0.0.x.

## Reproduction

A crate with `asl = { path = "<ngx_pep>/libasl" }`, `serde_cbor = "0.11"`; every test passes, that is, every panic
and the accepted key are observed (`cargo test --release -- --nocapture`).

```rust
use asl::client;
use asl::*;

fn config() -> Config {
    let (pk, sk) = generate_asl_keys(30, "").unwrap();
    let signed = pk.sign_with(b"cert", 1, |_| Ok(vec![0u8; 64])).unwrap();
    Config::new_with_keys(Environment::Testing, signed, sk, CertData::default()).unwrap()
}

fn panics(f: impl FnOnce() -> bool) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err()
}

#[test]
fn server_m3_key_confirmation_one_byte_longer() {
    let conf = config();
    let (cs, m1) = client::initiate_handshake(Environment::Testing).unwrap();
    let (ss, m2) = initiate_handshake(&conf, &m1, None).unwrap();
    let (_cont, m3) = client::continue_handshake(cs, &m2, |_| true).unwrap();
    let mut m3: Message3 = serde_cbor::from_slice(&m3).unwrap();
    m3.aead_ct_key_confirmation.push(0);
    assert!(panics(|| finish_handshake(&conf, ss, &serde_cbor::to_vec(&m3).unwrap()).is_ok()));
}

#[test]
fn client_m2_short_aead_ct() {
    let conf = config();
    let (cs, m1) = client::initiate_handshake(Environment::Testing).unwrap();
    let (_ss, m2) = initiate_handshake(&conf, &m1, None).unwrap();
    let mut m2: Message2 = serde_cbor::from_slice(&m2).unwrap();
    m2.aead_ct.truncate(5);
    let m2 = serde_cbor::to_vec(&m2).unwrap();
    assert!(panics(|| client::continue_handshake(cs, &m2, |_| true).is_ok()));
}

#[test]
fn client_m4_wrong_length() {
    let conf = config();
    let (cs, m1) = client::initiate_handshake(Environment::Testing).unwrap();
    let (ss, m2) = initiate_handshake(&conf, &m1, None).unwrap();
    let (cont, m3) = client::continue_handshake(cs, &m2, |_| true).unwrap();
    let (_session, m4) = finish_handshake(&conf, ss, &m3).unwrap();
    let mut m4: Message4 = serde_cbor::from_slice(&m4).unwrap();
    m4.aead_ct_key_confirmation.push(0);
    let m4 = serde_cbor::to_vec(&m4).unwrap();
    assert!(panics(|| client::finish_handshake(cont, &m4).is_ok()));
}

#[test]
fn mlkem_public_key_not_validated() {
    let conf = config();
    let (_cs, m1) = client::initiate_handshake(Environment::Testing).unwrap();
    let mut m1: Message1 = serde_cbor::from_slice(&m1).unwrap();
    m1.pqc_pk[..1152].fill(0xff);
    assert!(initiate_handshake(&conf, &serde_cbor::to_vec(&m1).unwrap(), None).is_ok());
}
```
