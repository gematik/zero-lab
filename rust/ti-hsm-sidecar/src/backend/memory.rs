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

//! A backend in memory, for the core's tests only: keys held as RustCrypto values, so that
//! the interface's rules are tested without a token. It protects nothing and is never
//! built outside `cargo test`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut as _, KeyInit as _, Nonce, Tag};
use p256::ecdsa::signature::hazmat::PrehashSigner as _;

use super::{BackendError, BackendErrorKind, KeyBackend, KeyKind, KeySpec, Sealed};

pub(crate) enum Key {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    Aes256([u8; 32]),
}

impl Key {
    fn kind(&self) -> KeyKind {
        match self {
            Key::P256(_) => KeyKind::EcdsaP256,
            Key::P384(_) => KeyKind::EcdsaP384,
            Key::Aes256(_) => KeyKind::Aes256Gcm,
        }
    }
}

/// A store that hangs while a test holds it closed, as a token that stops answering.
#[derive(Default)]
pub(crate) struct Gate {
    closed: Mutex<bool>,
    opened: Condvar,
}

impl Gate {
    // Only the transport's tests hold a store closed.
    #[cfg(feature = "http")]
    pub(crate) fn close(&self) {
        *self.closed.lock().unwrap_or_else(PoisonError::into_inner) = true;
    }

    #[cfg(feature = "http")]
    pub(crate) fn open(&self) {
        *self.closed.lock().unwrap_or_else(PoisonError::into_inner) = false;
        self.opened.notify_all();
    }

    fn pass(&self) {
        let mut closed = self.closed.lock().unwrap_or_else(PoisonError::into_inner);
        while *closed {
            closed = self
                .opened
                .wait(closed)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Keys by `key_id`, certificates beside them, and what the next calls should meet.
#[derive(Default)]
pub(crate) struct MemoryBackend {
    pub(crate) keys: HashMap<String, Key>,
    pub(crate) certificates: HashMap<String, Vec<u8>>,
    /// Kinds whose operation the store does not offer.
    pub(crate) unsupported: Vec<KeyKind>,
    /// What every call fails with, while set: a store that is busy or away. Shared, so that
    /// a test changes it after the core took the backend.
    pub(crate) failing: Arc<Mutex<Option<BackendErrorKind>>>,
    /// Signatures one byte short: a store that returns what it should not.
    pub(crate) short_signatures: bool,
    /// Where `check` hangs while closed.
    pub(crate) checking: Arc<Gate>,
    /// Where signing hangs while closed.
    pub(crate) signing: Arc<Gate>,
    pub(crate) counter: AtomicU64,
}

impl MemoryBackend {
    fn key(&self, key_id: &str) -> Result<&Key, BackendError> {
        if let Some(kind) = *self.failing.lock().unwrap_or_else(PoisonError::into_inner) {
            return Err(BackendError::new(kind, format!("key {key_id}: failing")));
        }
        self.keys
            .get(key_id)
            .ok_or_else(|| BackendError::new(BackendErrorKind::Missing, format!("no key {key_id}")))
    }

    fn aes(&self, key_id: &str) -> Result<Aes256Gcm, BackendError> {
        match self.key(key_id)? {
            Key::Aes256(value) => Aes256Gcm::new_from_slice(value)
                .map_err(|_| BackendError::new(BackendErrorKind::Failed, "AES key")),
            _ => Err(BackendError::new(BackendErrorKind::Unfit, "not an AES key")),
        }
    }
}

impl KeyBackend for MemoryBackend {
    fn describe(&self) -> String {
        "memory, for tests".to_owned()
    }

    fn open(&self, spec: &KeySpec) -> Result<(), BackendError> {
        if self.unsupported.contains(&spec.kind) {
            return Err(BackendError::new(
                BackendErrorKind::Unsupported,
                format!("key {}: not offered", spec.key_id),
            ));
        }
        if self.key(&spec.key_id)?.kind() != spec.kind {
            return Err(BackendError::new(
                BackendErrorKind::Unfit,
                format!("key {}: another kind", spec.key_id),
            ));
        }
        Ok(())
    }

    fn sign_digest(&self, key_id: &str, digest: &[u8]) -> Result<Vec<u8>, BackendError> {
        self.signing.pass();
        let failed = |_| BackendError::new(BackendErrorKind::Failed, "sign");
        let key = self.key(key_id)?;
        // The trait's contract, held as a token holds it: a digest of the curve's length.
        if key.kind().field_len() != Some(digest.len()) {
            return Err(BackendError::new(
                BackendErrorKind::Input,
                "a digest of the curve's length",
            ));
        }
        let mut signature = match key {
            Key::P256(key) => {
                let signature: p256::ecdsa::Signature = key.sign_prehash(digest).map_err(failed)?;
                signature.to_bytes().to_vec()
            }
            Key::P384(key) => {
                let signature: p384::ecdsa::Signature = key.sign_prehash(digest).map_err(failed)?;
                signature.to_bytes().to_vec()
            }
            Key::Aes256(_) => return Err(BackendError::new(BackendErrorKind::Unfit, "AES")),
        };
        if self.short_signatures {
            signature.pop();
        }
        Ok(signature)
    }

    fn public_point(&self, key_id: &str) -> Result<Vec<u8>, BackendError> {
        match self.key(key_id)? {
            Key::P256(key) => Ok(key.verifying_key().to_sec1_point(false).as_bytes().to_vec()),
            Key::P384(key) => Ok(key.verifying_key().to_sec1_point(false).as_bytes().to_vec()),
            Key::Aes256(_) => Err(BackendError::new(BackendErrorKind::Unfit, "AES")),
        }
    }

    fn encrypt(
        &self,
        key_id: &str,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Sealed, BackendError> {
        let cipher = self.aes(key_id)?;
        let mut iv = [0u8; 12];
        iv[4..].copy_from_slice(&self.counter.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        let nonce = Nonce::<Aes256Gcm>::from(iv);
        let mut ciphertext = plaintext.to_vec();
        let tag = cipher
            .encrypt_inout_detached(&nonce, associated_data, ciphertext.as_mut_slice().into())
            .map_err(|_| BackendError::new(BackendErrorKind::Failed, "encrypt"))?;
        Ok(Sealed {
            iv: iv.to_vec(),
            ciphertext,
            tag: tag.to_vec(),
        })
    }

    fn decrypt(
        &self,
        key_id: &str,
        sealed: &Sealed,
        associated_data: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        let cipher = self.aes(key_id)?;
        let input = |_| BackendError::new(BackendErrorKind::Input, "IV or tag length");
        let nonce = Nonce::<Aes256Gcm>::try_from(sealed.iv.as_slice()).map_err(input)?;
        let tag = Tag::<Aes256Gcm>::try_from(sealed.tag.as_slice()).map_err(input)?;
        let mut plaintext = sealed.ciphertext.clone();
        cipher
            .decrypt_inout_detached(
                &nonce,
                associated_data,
                plaintext.as_mut_slice().into(),
                &tag,
            )
            .map_err(|_| {
                BackendError::new(
                    BackendErrorKind::NotAuthentic,
                    format!("decrypt with key {key_id}: not authentic"),
                )
            })?;
        Ok(plaintext)
    }

    fn certificate(&self, key_id: &str) -> Result<Option<Vec<u8>>, BackendError> {
        self.key(key_id)?;
        Ok(self.certificates.get(key_id).cloned())
    }

    fn check(&self) -> Result<String, BackendError> {
        self.checking.pass();
        match *self.failing.lock().unwrap_or_else(PoisonError::into_inner) {
            Some(kind) => Err(BackendError::new(kind, "failing")),
            None => Ok("the memory answers".to_owned()),
        }
    }
}
