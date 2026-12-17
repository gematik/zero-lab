# bpx509

Parses X.509 certificates with public keys on the Brainpool curves brainpoolP256r1,
brainpoolP384r1 and brainpoolP512r1 (RFC 5639), which Go's `crypto/x509` refuses.

```go
cert, err := bpx509.ParseCertificate(der)
if err != nil {
	return err
}
err = cert.CheckSignatureFrom(issuer)
```

| Function | Purpose |
|---|---|
| `ParseCertificate` | `x509.ParseCertificate`, also for keys on the three curves |
| `ValidatePublicKey` | checks that a key from another source is a point of its curve |
| `P256r1`, `P384r1`, `P512r1` | the curves as `elliptic.Curve` |

## Scope

- Public data only. Signing, ECDH and private keys are in [`go/brainpool`](../brainpool).
- Signatures are verified by `crypto/ecdsa`, the rest of a certificate is parsed by `crypto/x509`.
- The curve arithmetic is `crypto/elliptic`'s generic one, which is deprecated and not
  constant-time. Do not use the curves with a private key.
- A curve has to be named by its OID and a point to be uncompressed (BSI TR-03111 §3.2.1).
  Explicit curve parameters and compressed points are refused.
- No dependencies outside the standard library.

## Tests

| Tested | Against |
|---|---|
| Curve parameters | RFC 5639 §2.2 and §3 |
| Scalar multiplication | RFC 7027 appendix A |
| Point arithmetic, signature verification | a second implementation in the tests, after BSI TR-03111 §4.2.1.2 |
| Signature verification | Project Wycheproof, all three curves |
| Public keys and curve identifiers | BSI TR-03111 §3.2.1 and §6 |
| Certificates and chains | the BSI's Smart Metering PKI, gematik's test PKI |

`go test ./...` runs them; `GO_MODULES=bpx509 just fuzz 60` in `go/` runs the fuzz targets.
The sources of the test data are in [testdata](testdata/README.md).
