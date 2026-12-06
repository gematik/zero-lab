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

//! What the core asks of a store of keys, and nothing of how the store is reached.
//!
//! [`crate::HsmProxy`] holds the interface's rules: which keys it serves and of what kind,
//! what input it takes, the form of a signature and a public key, and the kind of a
//! refusal. A [`KeyBackend`] holds the keys and does the private-key operation; the one in
//! production is PKCS#11 ([`crate::Pkcs11Backend`]), whichever vendor's module is loaded.
//! A backend speaks of keys by their label in the store only; its handles, sessions and return codes
//! stay inside it.

#[cfg(feature = "grpc")]
pub(crate) mod grpc;
#[cfg(test)]
pub(crate) mod memory;
#[cfg(feature = "pkcs11")]
pub(crate) mod pkcs11;

use std::fmt;

/// What a key is for. The interface names its keys by `key_id` only; which kind a key is,
/// the sidecar is told ([`KeySpec`]), never guessed from the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyKind {
    /// An ECDSA signing key on P-256.
    EcdsaP256,
    /// An ECDSA signing key on P-384.
    EcdsaP384,
    /// An AES-256 key-encryption key for AES-256-GCM.
    Aes256Gcm,
}

impl KeyKind {
    /// For a signing key, the length of a coordinate and of r and of s in bytes; `None`
    /// for a key-encryption key.
    #[must_use]
    pub fn field_len(self) -> Option<usize> {
        match self {
            KeyKind::EcdsaP256 => Some(32),
            KeyKind::EcdsaP384 => Some(48),
            KeyKind::Aes256Gcm => None,
        }
    }
}

/// A key in the store: its label and its kind. Which `key_id` of the interface it is served
/// under is the core's ([`crate::KeySet`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySpec {
    /// The key's label in the store (`CKA_LABEL`).
    pub label: String,
    /// What the key is.
    pub kind: KeyKind,
}

/// An AES-GCM ciphertext with the IV it was made with and its 128-bit tag, as the HSM proxy
/// interface carries them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// The IV, 12 bytes.
    pub iv: Vec<u8>,
    /// The ciphertext, without the tag.
    pub ciphertext: Vec<u8>,
    /// The tag, 16 bytes.
    pub tag: Vec<u8>,
}

/// The kind of a backend's refusal, which the core maps to the interface's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackendErrorKind {
    /// Every connection to the store is in use: the store is answering others.
    Busy,
    /// The store does not answer, or not as the logged-in user.
    Unavailable,
    /// No key of that label and kind is in the store.
    Missing,
    /// The key is in the store but not fit to serve: another kind, extractable, or not for
    /// this use.
    Unfit,
    /// The store does not offer an operation the key's kind needs.
    Unsupported,
    /// The ciphertext, IV, tag or associated data do not authenticate.
    NotAuthentic,
    /// The input is not one the operation takes; found before the store saw it.
    Input,
    /// The store refused, or returned something it should not.
    Failed,
}

/// A backend's refusal: its kind and a message that names the operation, the key and the
/// store's own code, never data, a PIN or key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackendError {
    /// The kind.
    pub kind: BackendErrorKind,
    /// The message.
    pub message: String,
}

impl BackendError {
    /// A refusal of `kind` with `message`.
    #[must_use]
    pub fn new(kind: BackendErrorKind, message: impl Into<String>) -> BackendError {
        BackendError {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BackendError {}

/// A store of keys that signs, encrypts and decrypts with them and never gives them out.
///
/// Every method may block; the core calls them where blocking is allowed. A backend that
/// loses its connection finds its keys again by label and tries once more: every
/// operation here may be repeated.
pub trait KeyBackend: Send + Sync {
    /// What the store is, for `HealthCheck` and the start line (a module's `C_GetInfo`).
    fn describe(&self) -> String;

    /// Finds `key` in the store, checks that it is fit for its kind and that the store
    /// offers what the kind needs, and keeps it for the other calls. Nothing is made.
    ///
    /// # Errors
    ///
    /// [`BackendErrorKind::Missing`], [`BackendErrorKind::Unfit`] or
    /// [`BackendErrorKind::Unsupported`], naming the key; others if the store fails.
    fn open(&self, key: &KeySpec) -> Result<(), BackendError>;

    /// An ECDSA signature over `digest` with the opened signing key `label`, as r and s
    /// (IEEE P1363). `digest` has the curve's field length: the core hashes and fits it.
    ///
    /// # Errors
    ///
    /// A [`BackendError`] naming the operation and the key.
    fn sign_digest(&self, label: &str, digest: &[u8]) -> Result<Vec<u8>, BackendError>;

    /// The public key of the opened signing key `label` as an uncompressed SEC1 point.
    ///
    /// # Errors
    ///
    /// A [`BackendError`] naming the operation and the key.
    fn public_point(&self, label: &str) -> Result<Vec<u8>, BackendError>;

    /// AES-256-GCM of `plaintext` with the opened key-encryption key `label`, with
    /// `associated_data` authenticated and a fresh 96-bit IV.
    ///
    /// # Errors
    ///
    /// A [`BackendError`] naming the operation and the key.
    fn encrypt(
        &self,
        label: &str,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Sealed, BackendError>;

    /// The plaintext of `sealed` under the opened key-encryption key `label`, if it and
    /// `associated_data` authenticate.
    ///
    /// # Errors
    ///
    /// [`BackendErrorKind::NotAuthentic`] if they do not; others naming the key.
    fn decrypt(
        &self,
        label: &str,
        sealed: &Sealed,
        associated_data: &[u8],
    ) -> Result<Vec<u8>, BackendError>;

    /// The DER of the certificate the store keeps under `label`, if any.
    ///
    /// # Errors
    ///
    /// A [`BackendError`] naming the key.
    fn certificate(&self, label: &str) -> Result<Option<Vec<u8>>, BackendError>;

    /// Whether the store answers now, as the user the keys need, and what answered: a few
    /// words for the log line of a change of health, naming no data.
    ///
    /// # Errors
    ///
    /// [`BackendErrorKind::Busy`] when every connection is in use, which counts as
    /// answering; [`BackendErrorKind::Unavailable`] when it does not answer.
    fn check(&self) -> Result<String, BackendError>;
}
