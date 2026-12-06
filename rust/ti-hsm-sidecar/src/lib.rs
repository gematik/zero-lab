/*
 * Copyright (Change Date see Readme), gematik GmbH
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be approved by the
 * European Commission – subsequent versions of the EUPL (the "Licence").
 * You may not use this work except in compliance with the Licence.
 *
 * You find a copy of the Licence in the "Licence" file or at
 * https://joinup.ec.europa.eu/collection/eupl/eupl-text-eupl-12
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either expressed or implied.
 * In case of changes by gematik find details in the "Readme" file.
 *
 * See the Licence for the specific language governing permissions and limitations under the Licence.
 *
 * *******
 *
 * For additional notes and disclaimer from gematik and in case of changes by gematik,
 * find details in the "Readme" file.
 */

//! The HSM proxy sidecar: gematik's HSM proxy interface on keys reached over PKCS#11, or held
//! by an elder HSM proxy called over gRPC.
//!
//! A workload that keeps a key in an HSM reaches it through a key provider sidecar over a
//! Unix socket; the vendor's library is never in the workload's image
//! ([servers](../../docs/design/servers.md), rule 6). This crate is that sidecar: it loads
//! the PKCS#11 module it is given, and a software token in development goes through
//! exactly the calls a vendor's module gets in production.
//!
//! The layers, each usable without the next:
//!
//! - the core ([`HsmProxy`]): the interface's operations and rules, without a transport and
//!   without knowing how keys are reached; it asks a [`KeyBackend`];
//! - the gRPC backend (`GrpcBackend`, behind `grpc`): an elder HSM proxy's `HsmProxyService`,
//!   the client generated from `proto/`;
//! - the sidecar around a backend (`sidecar`, behind `http`): what both binaries share;
//! - the PKCS#11 backend ([`Pkcs11Backend`], behind `pkcs11`) on the adapter ([`Module`], [`Token`], [`Pool`]):
//!   one generic way to a key, whichever vendor's module is loaded;
//! - the transports ([`transport`]): what they share, the listener and its TLS, behind the
//!   feature `transport`, and the HTTP one ([`transport::http`], `docs/http-profile.md`) behind
//!   `http`, on by default, the one module that depends on hyper.
//!
//! [`Module::load`] loads and initialises a module, [`Module::pool`] logs in sessions on a
//! token by its label, and a [`Token`] finds keys by label and uses them: ECDSA signatures
//! over a digest, AES-256-GCM encryption and decryption with associated data. A key served
//! is on the token, not extractable, and for its one use; the sidecar makes none. An error
//! names the operation, the key's label and the PKCS#11 return code, never data.
//!
//! Provisioning a development or test token, its PINs and its keys, is [`provision`]'s,
//! behind the feature `simulator`, and the binary `hsm-provision`'s (servers.md rule 17).

mod backend;
mod health;
mod keys_file;
pub mod log;
#[cfg(feature = "pkcs11")]
mod pkcs11;
#[cfg(feature = "pkcs11")]
mod pool;
#[cfg(feature = "simulator")]
pub mod provision;
mod secret_file;
mod service;
#[cfg(feature = "http")]
pub mod sidecar;
#[cfg(feature = "transport")]
pub mod transport;

#[cfg(feature = "grpc")]
pub use backend::grpc::{GrpcBackend, Upstream};
#[cfg(feature = "pkcs11")]
pub use backend::pkcs11::Pkcs11Backend;
pub use backend::{BackendError, BackendErrorKind, KeyBackend, KeyKind, KeySpec, Sealed};
pub use health::{Change, HealthState, Outcome};
pub use keys_file::{
    Callers, KeySet, KeysFileError, MAX_KEY_ID_LEN, Role, Served, addressable,
    digest as keys_file_digest, parse_callers, parse_keys,
};
#[cfg(feature = "conformance")]
pub use pkcs11::KeyFacts;
#[cfg(feature = "pkcs11")]
pub use pkcs11::{Curve, Error, Iv, KeyEncryptionKey, Module, SigningKey, Token};
#[cfg(feature = "pkcs11")]
pub use pool::Pool;
pub use secret_file::secret_mode;
pub use service::{
    Certificate, Digest, Failure, FailureKind, Health, HsmProxy, MAX_DATA_LEN, PublicKey,
    StartError,
};
