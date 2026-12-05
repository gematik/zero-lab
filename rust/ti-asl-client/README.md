# ti-asl-client

The client of ZETA/ASL, the VAU protocol on ML-KEM-768 of gemSpec_Krypt 2.51.0, chapter 7, as a
core without I/O: the host posts the bytes the crate gives it and hands back what the server
answered; the crate decides. It runs wherever the host's HTTP client runs, `wasm32` included.

- `handshake`: messages 1 to 4 as states (`start`, `AwaitingM2::receive_m2`,
  `AwaitingKeys::finish_keys`, `AwaitingM4::receive_m4`), each consuming the server's bytes.
- `verify`: the checks of the server's signed keys (A_26938) against the TI's trust material,
  through ti-pki: `exp`, both keys, `cert_hash`, validity, the chain to a TI root, C.FD.AUT of
  the component PKI, the role the client wants (`oid_zeta-guard` for a ZETA Guard), the stapled
  OCSP response (good, at most 24 hours old) and the ES256 signature, as `r ‖ s` or DER. Under
  `Verification::Enforce` the first check that does not hold ends the handshake before
  message 3; `Warn` reports and goes on; `Off` only keeps the keys usable.
- `Session`: the channel. It owns its counters, takes them atomically and cannot be cloned, so
  concurrent requests never share an IV; a response is opened for its own request only
  (A_26931). The tracing header exists outside production only (A_26942).
- `messages`: the CBOR messages, read by a strict decoder of the crate's own: definite lengths,
  shortest forms, no tags, floats or duplicate keys, nothing after the item, bounded sizes.
- `inner::request`: the inner HTTP/1.1 request, always with `Content-Length`; a caller's
  framing headers or line breaks are refused.

Secrets are wiped when their state is dropped, on success and on failure, and no type prints
one. A peer's lengths are errors with the code of A_26924, never panics.

## Deviations

- libasl's test vector of message 4 (`go/epa/vau/testdata/libasl/client_m4.cbor`) is a map of
  indefinite length; the strict decoder refuses it. libasl's server writes definite maps, and
  every other vector decodes and re-encodes byte for byte.
- The order of map keys is not checked: libasl writes its structs' order, not RFC 8949's
  canonical one.
- The CertData cache of A_26923 is the host's: the crate names the path and re-checks
  `cert_hash` on whatever the host hands it.

## Tests

`cargo test -p ti-asl-client` runs the client against a server unit of the tests' own, in one
process, with a PKI and OCSP responses made in the test; libasl's vectors; and the traceability
table (`docs/traceability.md`). `just asl-zeta` runs it against a live server
(`TI_TEST_ASL_URL`), `just fuzz-ti-asl-client` fuzzes every decoder of what a server sends.

## License

EUPL-1.2. Copyright, licence and gematik's notes: [repository README](https://github.com/gematik/zero-lab#license).
