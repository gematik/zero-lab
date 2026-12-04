# ti-pki

X.509 certificate validation against the rules of the gematik Telematikinfrastruktur (TI)
PKI: chains built through the intermediates the TSL publishes up to gematik's root anchors,
RFC 5280 path checks, OCSP revocation, and the role-OID and certificate-policy requirements
gemSpec_OID attaches to each certificate type, packaged as named profiles for the common TI
use cases.

## Status

Implemented: roots.json verified from the embedded anchor (the A_28419 cross-certificate
walk), the TSL's CAs kept only when a verified root signed them, chain building, path
validation, the gemSpec_Krypt key check, certificate types and profiles, OCSP for the end
entity (a CA's standing is its status in the verified TSL), and loading with cache, bundle and reload. The TSL
is verified by the detached signature gematik publishes next to it, with the signer's
status from the published OCSP response (`spec/tsl-detached`), then the signer under the
TSL signer CA, `NextUpdate` and the sequence (`spec/tsl-xmldsig` parts B to G). It stays a
source of candidate intermediates, not of trust.

The gematik specifications it implements, in the versions it follows:
[gemSpec_PKI V2.28.0](https://gemspec.gematik.de/downloads/gemSpec/gemSpec_PKI/gemSpec_PKI_V2.28.0.html),
[gemSpec_TSL V1.25.0](https://gemspec.gematik.de/downloads/gemSpec/gemSpec_TSL/gemSpec_TSL_V1.25.0.html),
[gemSpec_Krypt V2.51.0](https://gemspec.gematik.de/downloads/gemSpec/gemSpec_Krypt/gemSpec_Krypt_V2.51.0.html),
[gemKPT_PKI_TIP V2.14.0](https://gemspec.gematik.de/downloads/gemKPT/gemKPT_PKI_TIP/gemKPT_PKI_TIP_V2.14.0.html).
The TSL rules derived from them are in
[`spec/tsl-detached`](../../spec/tsl-detached/README.md) and
[`spec/tsl-xmldsig`](../../spec/tsl-xmldsig/README.md).

It started as a port of the Go package
[`gempki`](https://github.com/gematik/zero-lab/tree/go/gempki/v0.23.1/go/gempki) (archived) and keeps its error
codes, certificate-type names and revocation table. How it differs from gematik's reference
implementation GemLibPki, and why: [`docs/gemlibpki-comparison.md`](../docs/gemlibpki-comparison.md).

ti-pki is not published to crates.io; depend on the repository at a commit you have reviewed:

```toml
[dependencies]
ti-pki = { git = "https://github.com/gematik/zero-lab", rev = "<commit>" }
```

## Quick start: validate a certificate

The example from the crate documentation, where it runs as a test: an SMC-B certificate of
the reference environment, its profile picked from the certificate, revocation off.

```rust
use std::sync::Arc;

use ti_pki::revocation::{RevocationMode, Unchecked};
use ti_pki::{Env, Tier, Timestamp, TrustConfig, profile, roots};

let config = TrustConfig {
    revocation: RevocationMode::Disabled,
    ..TrustConfig::preset(Env::Ref) // needs the `dangerous-nonprod` feature
};
config.validate(Tier::NonProd)?;
let now = Timestamp::parse_rfc3339("2026-06-01T00:00:00Z").unwrap();
let store = Arc::new(roots::load(&config, now)?.store());

// The end entity first, then its CA; normally the CA comes from the TSL.
let certs = ti_pki::parse_pem_certificates(pem.as_bytes())?;

let selection = profile::select_for_cert(&certs[0]);
let (Some(profile), Some(cert_type)) = (selection.profile, selection.cert_type) else {
    return Err(format!("no profile: {}", selection.detail).into());
};
let validator = profile.validator(&config, store, cert_type);
let result = validator.validate(&certs, now, &Unchecked).await?;
assert!(result.valid, "{:?}", result.errors);
```

What a validation checks, in this order (`spec/pki-path` VALID-001): the chain to a root of
the environment, RFC 5280 path validation, the profile's requirements on the end entity
(type, roles, policies, key usage), the gemSpec_Krypt key check (VALID-002: RSA-2048 is a
warning since 2026), the CAs the TSL names and the types it lets them issue, a CA it revoked,
and the end entity's revocation by OCSP; a CA's standing is its status in the verified TSL
(VALID-008), not an OCSP query. Valid means no error; warnings never decide.

## Configuration

Everything that differs between TI environments is a field of `TrustConfig`. Start from a
preset, override fields with struct update, and validate for the tier you run in:

```rust
use ti_pki::{Tier, TrustConfig};

let config = TrustConfig::preset_prod();
config.validate(Tier::Prod)?;
```

`preset_prod` checks revocation HardFail. Presets for the non-production environments
(`TrustConfig::preset(Env::Test)` and so on) carry TEST-ONLY anchors and exist only with the
`dangerous-nonprod` feature; production builds leave it off.

## In production

Production validation needs three things the quick start leaves out:

- **The TSL's intermediates.** The store above holds the roots only; the TSL publishes the
  CAs below them ([`tsl`](src/tsl.rs)). Loading (below) verifies roots.json and the TSL and
  builds the store from both.
- **Revocation.** [`ocsp::OcspChecker`](src/ocsp.rs) (feature `load`) asks the end
  entity's responder over the host's transport and caches the answer; pass it in place of
  `Unchecked`. The certificate decides the response's time rule: A_23225
  for every certificate but QES (`producedAt` up to an hour old) and GS-A_5215 for QES
  (37.5 s); nothing chooses another. A QES certificate's response older than 37.5 s that
  is accepted under a raised maximum age leaves the warning `ocsp_response_old`.
- **Current trust material.** The TSL changes; a long-running host reloads it (below).

## Offline

[`offline::Check`](src/offline.rs) judges certificates against a TSL and roots the caller
already holds, with no network: what `ti pki verify --offline` decides, and what a browser
does. `Check::new(env, config, roots, tsl_xml, tsl_signature, now)` verifies the trust
material once; `check(&certs, now)` then judges any number of certificates against it.
Revocation is not checked: OCSP needs a network.

## TLS servers

[`tls`](src/tls.rs) judges a TI TLS server under the `ti` profile of
[`spec/pki-validation`](../../spec/pki-validation/README.md), independent of the TLS
library; the adapter that plugs it into rustls, and the `web` profile for internet servers,
are in [ti-tls](../ti-tls/README.md).

## Loading trust material

With the `load` feature, `ti_pki::load` loads roots.json and the TSL through pluggable,
untrusted loaders, verifies them, and swaps them into a shared trust store. Air-gapped,
never touching the network: serve a pre-populated store and fall back to a bundle.

```rust
let bundle = StaticLoader::from_bundle(Bundle::read("/etc/ti-pki/bundle.json")?, &cfg)?;
let offline = CachingLoader::new(
    bundle.clone(),
    my_kv,
    Timestamp::now,
    CachePolicy { offline: true, ..CachePolicy::default() },
);
let loader = FallbackLoader::new(offline, bundle);
```

## Long-running hosts: hot reload

A server keeps its trust material current without restarting: a cache, an offline fallback
and a reloader the host ticks on its own runtime.

```rust
use std::sync::Arc;
use ti_pki::load::{
    Bundle, CachePolicy, CachingLoader, FallbackLoader, HttpLoader, ReloadOutcome,
    ReloadPolicy, Reloader, StaticLoader,
};
use ti_pki::{Tier, Timestamp, TrustConfig};

let cfg = TrustConfig::preset_prod();
let transport = my_transport; // any load::Transport; proxy, timeouts, TLS are the host's
let online = CachingLoader::new(
    HttpLoader::new(&cfg, transport, Timestamp::now),
    my_kv, // any CacheStore
    Timestamp::now,
    CachePolicy::default(),
);
let bundle = StaticLoader::from_bundle(Bundle::read("/etc/ti-pki/bundle.json")?, &cfg)?;
let loader = FallbackLoader::new(online, bundle);
let reloader = Arc::new(Reloader::new(cfg, Tier::Prod, loader, Timestamp::now, ReloadPolicy::default())?);
if let ReloadOutcome::Expired { error } = reloader.tick().await {
    return Err(error.into()); // fail startup
}
// The host calls reloader.tick() when reloader.until_due() has passed, on its own runtime.
let store = reloader.handle().snapshot()?; // per request
```

Why the loaders look like this:

- **The host owns all I/O.** ti-pki holds the rules (which list is newer, what verifies,
  how long a copy stays fresh); the host supplies the [`Transport`](src/load/transport.rs)
  and the [`CacheStore`](../ti-cache): its HTTP client, proxy, timeouts and TLS, its disk
  or key-value store. The same loaders run in the `ti` CLI over ureq and files, in a
  server over its own client, and in the browser over `fetch` and IndexedDB.
- **Time is a function, `impl Fn() -> Timestamp`.** Hosts pass `Timestamp::now`, tests
  `|| Timestamp(1_767_225_600)`, the browser a closure over `Date.now()`. A value would
  freeze the clock of a reloader that runs for months; a trait would be ceremony for one
  call; a global would make time impossible to fix in a test. `Timestamp::now` does not
  exist on `wasm32-unknown-unknown`, where std has no clock and would panic.
- **The traits are async without a `Send` bound.** A browser's fetch answers with a
  promise whose future is not `Send`. The loaders bind their parameters with `MaybeSend`
  and `MaybeSync`: `Send` and `Sync` on native targets, so a `Reloader` can be shared
  across threads, nothing on wasm32. `tests/wasm32_not_send.rs`, type-checked by
  `just wasm32`, builds every loader over hosts that are neither. A native host that
  blocks implements the async methods by blocking inside them; ti-client does.

## Signature algorithms

Signatures are verified through `rustls_pki_types::SignatureVerificationAlgorithm`
implementations, chosen by key and signature algorithm. `TrustConfig::algorithms`
defaults to `ti_pki::algorithms::DEFAULT`: ECDSA on P-256, P-384, and, with the default
features, ECDSA on brainpoolP256r1 and brainpoolP384r1 (`brainpool`) and RSA PKCS#1 v1.5
and PSS (`rsa`). `ti_pki::algorithms::NIST` is everything but brainpool: what a client
without brainpool verifies, from the anchor GEM.RCA7 (P-256) down to the first brainpool
signature, and no TSL. Further implementations of
the trait (a FIPS-validated set, post-quantum algorithms) can be added to the set:

```rust
let config = TrustConfig {
    algorithms: [ti_pki::algorithms::DEFAULT, my_extra_algorithms].concat().into(),
    ..TrustConfig::preset_prod()
};
```

## Features

| Feature | Effect |
| --- | --- |
| `dangerous-nonprod` | Non-production presets, anchors and roots |
| `test-util` | `TrustConfig::for_lab_ca`, `FixedClock` and `MockTransport` for tests in downstream crates |
| `brainpool` (default) | ECDSA on brainpoolP256r1 / brainpoolP384r1 in the default algorithm set; most TI roots and CAs and both TSL signer CAs need it |
| `rsa` (default) | RSA PKCS#1 v1.5 and PSS in the default algorithm set; the historical RSA roots GEM.RCA2/6/9 need it for the roots walk |
| `load` | Loaders, cache, reloader, and `offline`: a TSL and roots.json the host holds verified, certificates checked against them; no HTTP client or executor; builds for wasm32 |
| `serde` | `Serialize` for the types of `model`, the JSON of the `ti` CLI and of `ti-wasm` |
| `os` | `FileTransport`, `Timestamp::now`, bundle files |

## License

EUPL-1.2. Copyright, licence and gematik's notes: [repository README](https://github.com/gematik/zero-lab#license).
