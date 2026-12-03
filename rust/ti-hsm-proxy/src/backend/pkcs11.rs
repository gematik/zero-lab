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

//! The PKCS#11 backend: the keys of one token, reached through a pool of sessions of
//! whichever module was loaded. The one user of the adapter ([`crate::Token`]) and of its
//! return codes.

use std::collections::HashMap;
use std::fmt;
use std::sync::{PoisonError, RwLock};
use std::time::Duration;

use cryptoki::mechanism::MechanismType;

use super::{BackendError, BackendErrorKind, KeyBackend, KeyKind, KeySpec, Sealed};
use crate::pkcs11::{Curve, Error, Iv, KeyEncryptionKey, SigningKey, Token};
use crate::pool::Pool;

#[derive(Clone)]
enum Handle {
    Signing(SigningKey),
    Encryption(KeyEncryptionKey),
}

/// The keys of one token behind a [`Pool`] of its sessions.
///
/// A token that restarts, or logs the application out, invalidates the sessions and the
/// handles of its keys. A call that meets that ([`Error::session_lost`]) has its session
/// replaced by the pool, finds its key again by its label, never making one, and is tried
/// once more.
pub struct Pkcs11Backend {
    pool: Pool,
    wait: Duration,
    iv: Iv,
    description: String,
    kinds: RwLock<HashMap<String, KeyKind>>,
    /// The handle of each key and the generation of the session it was found through
    /// ([`Token::generation`]); a handle of another generation is found again before use.
    handles: RwLock<HashMap<String, (Handle, u64)>>,
}

impl fmt::Debug for Pkcs11Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11Backend")
            .field("sessions", &self.pool.size())
            .field("description", &self.description)
            .finish_non_exhaustive()
    }
}

impl Pkcs11Backend {
    /// The keys behind `pool`. `wait` bounds how long a call waits for a free session;
    /// `iv` is where an AES-GCM IV comes from, which differs between tokens;
    /// `description` is what the module reported of itself ([`crate::Module::describe`]).
    #[must_use]
    pub fn new(pool: Pool, wait: Duration, iv: Iv, description: String) -> Pkcs11Backend {
        Pkcs11Backend {
            pool,
            wait,
            iv,
            description,
            kinds: RwLock::new(HashMap::new()),
            handles: RwLock::new(HashMap::new()),
        }
    }

    fn handle(&self, key_id: &str) -> Result<(Handle, u64), BackendError> {
        self.handles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key_id)
            .cloned()
            .ok_or_else(|| {
                BackendError::new(
                    BackendErrorKind::Missing,
                    format!("key {key_id} is not open"),
                )
            })
    }

    /// Finds `key_id` of `kind` on the token, with the generation of the session it was found
    /// through; nothing is made.
    fn find(&self, key_id: &str, kind: KeyKind) -> Result<Option<(Handle, u64)>, Error> {
        self.pool.with(self.wait, |token| {
            let found = match curve(kind) {
                Some(curve) => token.find_signing_key(key_id, curve)?.map(Handle::Signing),
                None => token
                    .find_key_encryption_key(key_id)?
                    .map(Handle::Encryption),
            };
            Ok(found.map(|handle| (handle, token.generation())))
        })
    }

    /// Finds `key_id` on the token again, after its handle was lost with its session.
    fn find_again(&self, key_id: &str) -> Result<(), BackendError> {
        let kind = self
            .kinds
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key_id)
            .copied()
            .ok_or_else(|| {
                BackendError::new(
                    BackendErrorKind::Missing,
                    format!("key {key_id} is not open"),
                )
            })?;
        let handle = self
            .find(key_id, kind)
            .map_err(|e| backend_error(&e, false))?
            .ok_or_else(|| {
                BackendError::new(
                    BackendErrorKind::Unavailable,
                    format!("key {key_id} is no longer on the token"),
                )
            })?;
        self.handles
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key_id.to_owned(), handle);
        Ok(())
    }

    /// Runs `operation` with the key `key_id`, once more after a lost session. A handle is
    /// used only with a session of the generation it was found in: after the module was
    /// initialised again the same number may name another key, so the key is found again
    /// by its label first.
    fn with_key<T>(
        &self,
        key_id: &str,
        decrypting: bool,
        operation: impl Fn(&Token, &Handle) -> Result<T, Error>,
    ) -> Result<T, BackendError> {
        let checked = |token: &Token, (handle, generation): &(Handle, u64)| {
            if token.generation() == *generation {
                operation(token, handle)
            } else {
                Err(Error::Key {
                    op: "use a handle of the module before it was initialised again",
                    key: key_id.to_owned(),
                    rv: Some(cryptoki::error::RvError::ObjectHandleInvalid),
                    detail: String::new(),
                })
            }
        };
        let handle = self.handle(key_id)?;
        match self.pool.with(self.wait, |token| checked(token, &handle)) {
            Err(e) if e.session_lost() => {
                self.find_again(key_id)?;
                let handle = self.handle(key_id)?;
                self.pool
                    .with(self.wait, |token| checked(token, &handle))
                    .map_err(|e| backend_error(&e, decrypting))
            }
            result => result.map_err(|e| backend_error(&e, decrypting)),
        }
    }

    fn with_signing_key<T>(
        &self,
        key_id: &str,
        operation: impl Fn(&Token, &SigningKey) -> Result<T, Error>,
    ) -> Result<T, BackendError> {
        self.with_key(key_id, false, |token, handle| match handle {
            Handle::Signing(key) => operation(token, key),
            Handle::Encryption(_) => Err(Error::KeyMismatch {
                key: key_id.to_owned(),
                reason: "it is a key-encryption key, not a signing key",
            }),
        })
    }

    fn with_encryption_key<T>(
        &self,
        key_id: &str,
        decrypting: bool,
        operation: impl Fn(&Token, &KeyEncryptionKey) -> Result<T, Error>,
    ) -> Result<T, BackendError> {
        self.with_key(key_id, decrypting, |token, handle| match handle {
            Handle::Encryption(key) => operation(token, key),
            Handle::Signing(_) => Err(Error::KeyMismatch {
                key: key_id.to_owned(),
                reason: "it is a signing key, not a key-encryption key",
            }),
        })
    }
}

impl KeyBackend for Pkcs11Backend {
    fn describe(&self) -> String {
        self.description.clone()
    }

    fn open(&self, key: &KeySpec) -> Result<(), BackendError> {
        let mechanism = match key.kind {
            KeyKind::EcdsaP256 | KeyKind::EcdsaP384 => MechanismType::ECDSA,
            KeyKind::Aes256Gcm => MechanismType::AES_GCM,
        };
        let offered = self
            .pool
            .with(self.wait, |token| token.has_mechanism(mechanism))
            .map_err(|e| backend_error(&e, false))?;
        if !offered {
            return Err(BackendError::new(
                BackendErrorKind::Unsupported,
                format!(
                    "key {}: the token does not offer {mechanism}, which a key of kind {:?} needs",
                    key.key_id, key.kind
                ),
            ));
        }
        let handle = self
            .find(&key.key_id, key.kind)
            .map_err(|e| backend_error(&e, false))?
            .ok_or_else(|| {
                BackendError::new(
                    BackendErrorKind::Missing,
                    format!("key {} is not on the token", key.key_id),
                )
            })?;
        self.kinds
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.key_id.clone(), key.kind);
        self.handles
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.key_id.clone(), handle);
        Ok(())
    }

    fn sign_digest(&self, key_id: &str, digest: &[u8]) -> Result<Vec<u8>, BackendError> {
        self.with_signing_key(key_id, |token, key| token.sign(key, digest))
    }

    fn public_point(&self, key_id: &str) -> Result<Vec<u8>, BackendError> {
        self.with_signing_key(key_id, Token::public_point)
    }

    fn encrypt(
        &self,
        key_id: &str,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Sealed, BackendError> {
        self.with_encryption_key(key_id, false, |token, key| {
            token.encrypt(key, plaintext, associated_data, self.iv)
        })
    }

    fn decrypt(
        &self,
        key_id: &str,
        sealed: &Sealed,
        associated_data: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        self.with_encryption_key(key_id, true, |token, key| {
            token.decrypt(key, sealed, associated_data)
        })
    }

    fn certificate(&self, key_id: &str) -> Result<Option<Vec<u8>>, BackendError> {
        self.with_signing_key(key_id, |token, _| token.certificate(key_id))
    }

    fn check(&self) -> Result<String, BackendError> {
        self.pool
            .with(self.wait, Token::check)
            .map(|()| "the token answers".to_owned())
            .map_err(|e| backend_error(&e, false))
    }
}

/// The curve of a signing key; `None` for a key-encryption key.
fn curve(kind: KeyKind) -> Option<Curve> {
    match kind {
        KeyKind::EcdsaP256 => Some(Curve::P256),
        KeyKind::EcdsaP384 => Some(Curve::P384),
        KeyKind::Aes256Gcm => None,
    }
}

fn backend_error(e: &Error, decrypting: bool) -> BackendError {
    let kind = match e {
        Error::Input(_) => BackendErrorKind::Input,
        Error::Busy(_) => BackendErrorKind::Busy,
        Error::Module { .. } | Error::NoToken(_) => BackendErrorKind::Unavailable,
        Error::KeyMismatch { .. } => BackendErrorKind::Unfit,
        Error::Key { .. } if decrypting && e.not_authentic() => BackendErrorKind::NotAuthentic,
        e if e.session_lost() => BackendErrorKind::Unavailable,
        _ => BackendErrorKind::Failed,
    };
    BackendError::new(kind, e.to_string())
}

#[cfg(test)]
mod tests {
    use cryptoki::error::RvError;

    use super::*;

    fn refused(rv: RvError) -> Error {
        Error::Key {
            op: "decrypt",
            key: "kek".to_owned(),
            rv: Some(rv),
            detail: String::new(),
        }
    }

    /// A_28829, TASK-389 #8: a ciphertext, tag or associated data that do not authenticate
    /// are the caller's invalid argument, whichever code the token says it with: Utimaco
    /// CryptoServer answers CKR_SIGNATURE_INVALID where SoftHSM2 answers
    /// CKR_ENCRYPTED_DATA_INVALID. Outside a decryption the codes keep their meaning.
    #[test]
    fn task_389_8_a_tag_that_does_not_verify_is_not_authentic_on_every_token() {
        for rv in [
            RvError::EncryptedDataInvalid,
            RvError::EncryptedDataLenRange,
            RvError::SignatureInvalid,
            RvError::UnknownErrorCode(0x35),
        ] {
            assert_eq!(
                backend_error(&refused(rv), true).kind,
                BackendErrorKind::NotAuthentic,
                "{rv:?}"
            );
            assert_eq!(
                backend_error(&refused(rv), false).kind,
                BackendErrorKind::Failed,
                "{rv:?}"
            );
        }
        assert_eq!(
            backend_error(&refused(RvError::KeyHandleInvalid), true).kind,
            BackendErrorKind::Unavailable
        );
        // What Utimaco answers on a session a failed decryption left unsettled is no verdict
        // on the caller's input.
        assert_eq!(
            backend_error(&refused(RvError::ArgumentsBad), true).kind,
            BackendErrorKind::Failed
        );
    }

    /// TASK-480: the codes that mean the module lost its HSM, after which the pool initialises
    /// it again, are a subset of those that end a session; a refused key or a bad argument is
    /// neither.
    #[test]
    fn task_480_a_lost_hsm_is_told_apart_from_a_lost_session_and_a_refusal() {
        for rv in [
            RvError::DeviceError,
            RvError::DeviceRemoved,
            RvError::TokenNotPresent,
            RvError::CryptokiNotInitialized,
        ] {
            assert!(refused(rv).module_lost(), "{rv:?}");
            assert!(refused(rv).session_lost(), "{rv:?}");
        }
        for rv in [
            RvError::SessionHandleInvalid,
            RvError::UserNotLoggedIn,
            RvError::KeyHandleInvalid,
        ] {
            assert!(!refused(rv).module_lost(), "{rv:?}");
            assert!(refused(rv).session_lost(), "{rv:?}");
        }
        for rv in [
            RvError::KeyFunctionNotPermitted,
            RvError::ArgumentsBad,
            RvError::GeneralError,
        ] {
            assert!(!refused(rv).module_lost(), "{rv:?}");
            assert!(!refused(rv).session_lost(), "{rv:?}");
        }
    }
}
