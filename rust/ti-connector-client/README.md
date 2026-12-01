# ti-connector-client

Client for the SOAP services of a gematik Konnektor in the Telematikinfrastruktur (TI):
the `.kon` configuration file, the service directory with version choice, and thin
facades over bindings generated from the gematik WSDLs.

```rust,no_run
use ti_connector_client::{Connector, Dotkon, Timeouts, Transport};

# async fn demo(transport: impl Transport) -> Result<(), Box<dyn std::error::Error>> {
let dotkon = Dotkon::parse(&std::fs::read("praxis.kon")?)?;
let connector = Connector::connect(&dotkon, transport, Timeouts::RECOMMENDED).await?;
for card in connector.cards().list(&[]).await? {
    println!("{} {:?} {}", card.card_type, card.iccsn, card.card_handle);
}
# Ok(()) }
```

## Services

| Facade | Service | Operations |
| --- | --- | --- |
| `cards()` | EventService 7.2 | list, get |
| `certificates()` | CertificateService 6.0 | read, read_all, expiration, verify |
| `pins()` | CardService 8.1 | status, verify, change |
| `auth()` | AuthSignatureService 7.4 | external_authenticate |
| `signatures()` | SignatureService 7.5 | sign (CAdES detached, PAdES), verify, job_number, stop, comfort signature |
| `encryption()` | EncryptionService 6.1 | encrypt (CMS), decrypt |

## Design

- **No HTTP code.** Requests go through the caller's `Transport`, which owns TLS
  (including the client certificate of `pkcs12` credentials), proxies, connection reuse
  and the per-request timeout. Traits have no `Send` bounds and the crate does no I/O,
  so it builds for `wasm32-unknown-unknown`.
- **Timeouts are configuration.** Every operation is `short` (lookups) or `long` (PIN
  entry, card cryptography); `Timeouts::RECOMMENDED` is 10 seconds and 5 minutes.
- **The binding picks the version.** Each service minor version has its own XML
  namespace. A call goes to the newest version the Konnektor advertises among those the
  crate has bindings for.
- **`${NAME}` in `.kon` files as the format says** (v1.1.0 §4, like the Go client): in
  the raw text, in any position. Stricter than §4: an unset variable is an error, not
  empty, and so is a value that would change the JSON's structure. A `.kon` file is
  trusted like a script, since it can send environment variables to its host.
- **Faults keep the gematik error trace**, read leniently: Konnektors differ in which
  trace fields they fill in.
- **Caching:** the service directory can be loaded through a `ti_cache::Cache`
  (`Connector::connect_cached`). Card data, PIN state and signatures are never cached.

## Model

`model` holds the read-only projections the front ends show: a card, its certificates and
PIN states, the Konnektor's status, services and product, its verdicts on a certificate or
a signature. The feature `serde` derives `Serialize` for them, the JSON of the `ti` CLI.

## Transport

ti-client implements `Transport` over blocking ureq with rustls
and ring (`ti_client::connector::UreqTransport`): the `.kon` trust store as ti-tls's
`konnektor` profile verifies it (pins by equality, CA chains checked for `expectedHost`), mutual
TLS from `pkcs12` credentials (`Credentials::client_identity`), basic auth. `check::run` runs
the configuration checks with the host's probe and transport.

Brainpool keys are not supported for TLS yet (ring has no brainpool): client
certificates and Konnektor server certificates must be P-256, P-384 or RSA.

## Tests against a real Konnektor

```sh
TI_TEST_KON_PATH=praxis.kon just konnektor-e2e
TI_TEST_KON_PATH=praxis.kon just konnektor-e2e-interactive
```

The first reads the service directory, the cards, their certificates and PIN states,
certificate expiry and the Konnektor's check of each C.AUT. The second (from `rust/`, run
by a person at the card terminal) verifies the PIN of an SMC-B (or else an HBA), entered at the card terminal,
checks an ExternalAuthenticate signature against the card's C.AUT, and with an SMC-B
signs and verifies CAdES and, given an unsigned PDF/A in `TI_TEST_PDFA_PATH`, PAdES
(Konnektors validate PDF/A conformance; the eHEX Konnektor answered 4111 for an already
signed one), then encrypts and decrypts.
`TI_TEST_KON_RECORD_DIR=DIR` writes every exchange (bodies only, never credentials) for
offline fixtures such as `tests/fixtures/recorded/`, which `tests/recorded.rs` replays
byte for byte. `tests/tls/generate.sh`
regenerates the OpenSSL certificates of the TLS tests.

## Adding an operation

1. Add it with its timeout class to `api.select.json` and run `just generate-connector`
   (Docker). The generator is wsdl2openapi at the tag and commit `generate/Dockerfile`
   pins; a newer one is a change of those two lines and a review of the regenerated
   bindings.
2. Write the facade method: build the request, `self.connector.call::<OpInput>(…)`,
   return the response or a light post-processing of it.
3. Add a fixture test with a captured response.

## License

EUPL-1.2. Copyright, licence and gematik's notes: [repository README](https://github.com/gematik/zero-lab#license).
