# hcsl

gematik's Hash based Certificate Status List,
[gemF_HCSL 1.0.0](https://gemspec.gematik.de/docs/gemF/gemF_HCSL/gemF_HCSL_V1.0.0/), in its
negative form (HNL, `hnl1`): a signed, sorted list of SHA-256 hashes cut to one length, which says
of a hash that it is on the list or that it is not, and the delta that makes one list out of the
one before. The format alone, on the standard library: the package does no I/O, reads no clock and
knows nothing of what is hashed, who issues a list or how it is fetched.

| Side | API | gemF_HCSL |
|---|---|---|
| issuer | `New` (hashes and the length of an entry), `List.Sign` (a `crypto.Signer` on P-256), `List.Bytes`, `List.Delta` | A_28695, A_28696, A_28714, A_28722, A_28723, A_28947 |
| client | `Parse`, `List.Verify`, `List.Apply`, `List.Contains`, `List.Len`, the fields `Time`, `AKI`, `SKI`, `Length` | A_28695, A_28696, A_28714, A_29029, A_28947, A_28958 |
| both | `Name`, `List.Name`, `DeltaName` | A_23191, A_28947 |

[TRACEABILITY.md](TRACEABILITY.md) lists every requirement of gemF_HCSL with the tests that prove
what the package keeps of it, and what it does not keep with the reason: the positive list (HPL,
`hpl1`), the CBOR documents `hcsl-certs.cbor` and `hcsl-config-<aki>.cbor`, paths through the hash
tree for a restricted runtime, and everything that needs a network, a clock or a certificate.

Decisions an auditor should know:

- **Reading is not verifying.** `Parse` and `List.Apply` return lists whose signatures nobody has
  checked yet. The caller picks the key the list's `SKI` names, from a certificate it has validated,
  and calls `List.Verify`, which checks both signatures. A delta carries only the signatures of its
  target, so the list it leads to verifies or the delta was not true.
- **The age of a list is the caller's.** `List.Time` is compared with the caller's clock
  (A_29030, A_29031); the package has none.
- **What is no list revokes everything.** The zero `List` holds every hash, as A_28958 has a
  certificate revoked when there is no list; no method panics on it, and nothing is signed, written
  or made of it.
- **Counts are the sender's.** `Parse` and `List.Apply` hold every count against the bytes that are
  there before multiplying with it or allocating by it, and take only entries that are sorted,
  without doubles, between the lowest and the highest value.
- **A delta is taken only from its source.** `List.Apply` asks for the source's time, length and
  issuer, adds only what is not on the list and removes only what is (`ErrSource`).
- **The length of an entry is the issuer's.** `New` takes it; the search for the shortest length at
  which revoked and valid hashes part (A_28714) needs the valid ones, which the package never sees.
- **Signing** takes a `crypto.Signer` on P-256, an HSM as well, and reads its answer strictly
  before writing r and s as 64 bytes (TR-03111 5.2.1).

```sh
go test ./...                                         # every kept requirement, the registry
GO_MODULES=./hcsl just fuzz 60                        # FuzzParse and FuzzApply, from go/
HCSL_BLESS=1 go test -run TestTraceability .          # rewrite TRACEABILITY.md after changing the registry
```
