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

//! The operations of the HSM proxy interface, without a transport and without knowing how
//! the keys are reached: what a transport decodes from a request it hands to [`HsmProxy`],
//! and what comes back it encodes. The rules of the interface are here; the private-key
//! operation is the [`KeyBackend`]'s. Every call may block on the backend; a transport runs
//! it where blocking is allowed.

use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use const_oid::ObjectIdentifier;
use const_oid::db::rfc5912::{ID_EC_PUBLIC_KEY, SECP_256_R_1, SECP_384_R_1};
use der::asn1::BitString;
use der::{Any, Decode as _, Encode as _};
use pem_rfc7468::LineEnding;
use sha2::Digest as _;
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::backend::{BackendError, BackendErrorKind, KeyBackend, KeyKind, KeySpec, Sealed};
use crate::health::Outcome;
use crate::keys_file::{KeySet, Role, Served};

/// The hash the interface asks for before signing (`DigestAlgorithm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Digest {
    /// `data` is the digest, of the curve's length.
    None,
    /// SHA-256 over `data`.
    Sha256,
    /// SHA-384 over `data`.
    Sha384,
    /// SHA-512 over `data`.
    Sha512,
}

/// A public key in the three forms `GetPublicKey` returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    /// SubjectPublicKeyInfo, PEM.
    pub pem: String,
    /// SubjectPublicKeyInfo, DER.
    pub der: Vec<u8>,
    /// A JSON Web Key with `kty`, `crv`, `x` and `y` (RFC 7518 §6.2.1).
    pub jwk_json: String,
}

/// The certificate of a key, as `GetCertificate` returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// The end-entity certificate, PEM.
    pub pem: String,
    /// The chain from the end entity on, PEM; the store holds the end entity only, so
    /// that is all of it.
    pub chain_pem: Vec<String>,
}

/// What `HealthCheck` reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    /// Whether the last background check found the backend answering, and it is current.
    pub serving: bool,
    /// The sidecar's version.
    pub version: &'static str,
    /// What the backend is, as it described itself at start.
    pub hsm_info: String,
}

/// The kind of a refusal, which a transport maps to its own status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FailureKind {
    /// The request is not one the operation takes.
    InvalidArgument,
    /// No key, or no certificate, of that `key_id`.
    NotFound,
    /// The key exists but is not for this operation.
    FailedPrecondition,
    /// An algorithm the interface names that this sidecar does not offer.
    Unimplemented,
    /// The backend is busy or does not answer.
    Unavailable,
    /// The backend did something it should not.
    Internal,
}

/// A refused operation: its kind and a message that names the operation, the key and the
/// backend's own code, never data.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct Failure {
    /// The kind.
    pub kind: FailureKind,
    /// The message.
    pub message: String,
}

impl Failure {
    fn new(kind: FailureKind, message: impl Into<String>) -> Failure {
        Failure {
            kind,
            message: message.into(),
        }
    }
}

impl From<BackendError> for Failure {
    fn from(e: BackendError) -> Failure {
        let kind = match e.kind {
            BackendErrorKind::Busy | BackendErrorKind::Unavailable | BackendErrorKind::Missing => {
                FailureKind::Unavailable
            }
            BackendErrorKind::Unfit => FailureKind::FailedPrecondition,
            BackendErrorKind::Unsupported => FailureKind::Unimplemented,
            BackendErrorKind::NotAuthentic | BackendErrorKind::Input => {
                FailureKind::InvalidArgument
            }
            _ => FailureKind::Internal,
        };
        Failure::new(kind, e.message)
    }
}

/// Why the sidecar did not start, or did not take a new set of keys.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// A key of the list is not in the store, by its label.
    #[error("key {0} is not on the token")]
    Missing(String),
    /// Two entries of the list have one `key_id`.
    #[error("key {0} is listed twice")]
    Duplicate(String),
    /// The keys named are not ones the sidecar serves.
    #[error(transparent)]
    Keys(#[from] crate::keys_file::KeysFileError),
    /// The backend refused a key: unfit, an operation its kind needs not offered, or the
    /// store failing.
    #[error(transparent)]
    Backend(#[from] BackendError),
}

/// The HSM proxy's operations on the keys it was told to serve, in a [`KeyBackend`].
///
/// The keys are a [`KeySet`] in force, which [`HsmProxy::replace`] swaps for another as a
/// whole while the proxy serves: a call takes the set in force when it starts and finishes on
/// it, so a switch refuses no call in flight.
pub struct HsmProxy {
    backend: Box<dyn KeyBackend>,
    keys: RwLock<Arc<KeySet>>,
    hsm_info: String,
}

impl fmt::Debug for HsmProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HsmProxy")
            .field("keys", &self.in_force().len())
            .field("hsm_info", &self.hsm_info)
            .finish_non_exhaustive()
    }
}

/// The longest input to sign or encrypt. The interface's operations take digests, short
/// messages and data-encryption keys; a larger request is refused before the store sees it.
pub const MAX_DATA_LEN: usize = 16 * 1024;

const GCM_IV_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;

impl HsmProxy {
    /// Opens each key of `keys` in `backend`, which checks that it is there, fit for its
    /// kind, and that the store offers what the kind needs. Nothing is made: keys are
    /// provisioned before the sidecar starts. Each key is served under its label as `key_id`;
    /// [`HsmProxy::start_with`] takes a keys file's set.
    ///
    /// # Errors
    ///
    /// [`StartError`] for a key that is listed twice, missing, unfit or not supported.
    pub fn start(
        backend: impl KeyBackend + 'static,
        keys: &[KeySpec],
    ) -> Result<HsmProxy, StartError> {
        if let Some(spec) = keys.iter().enumerate().find_map(|(i, spec)| {
            keys[..i]
                .iter()
                .any(|o| o.label == spec.label)
                .then_some(spec)
        }) {
            return Err(StartError::Duplicate(spec.label.clone()));
        }
        let set = KeySet::of(keys)?;
        HsmProxy::start_with(backend, set)
    }

    /// As [`HsmProxy::start`], for the keys of `keys`.
    ///
    /// # Errors
    ///
    /// [`StartError`] for a key that is missing, unfit or not supported.
    pub fn start_with(
        backend: impl KeyBackend + 'static,
        keys: KeySet,
    ) -> Result<HsmProxy, StartError> {
        open_all(&backend, &keys)?;
        Ok(HsmProxy {
            hsm_info: backend.describe(),
            backend: Box::new(backend),
            keys: RwLock::new(Arc::new(keys)),
        })
    }

    /// Puts `keys` in force in place of the set in force, after finding and checking every
    /// key of it in the store as [`HsmProxy::start`] does. A set that fails a check is not
    /// taken, and the set in force stays. Calls that started before go on with the set they
    /// started with.
    ///
    /// # Errors
    ///
    /// [`StartError`] for a key that is missing, unfit or not supported.
    pub fn replace(&self, keys: KeySet) -> Result<(), StartError> {
        open_all(self.backend.as_ref(), &keys)?;
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(keys);
        Ok(())
    }

    /// The set of keys in force.
    #[must_use]
    pub fn in_force(&self) -> Arc<KeySet> {
        Arc::clone(&self.keys.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Whether a caller that is every identity in `names` may use `key_id` under the set in
    /// force (gemSpec_ZETA A_28830).
    #[must_use]
    pub fn admits(&self, key_id: &str, names: &[String]) -> bool {
        self.in_force().callers().admits(key_id, names)
    }

    /// The key served under `key_id` now, if `role` allows `operation` on it.
    fn served(&self, key_id: &str, operation: Operation) -> Result<Served, Failure> {
        let keys = self.in_force();
        let served = keys
            .get(key_id)
            .ok_or_else(|| Failure::new(FailureKind::NotFound, format!("no key {key_id}")))?;
        if let Some(role) = served.role
            && !operation.allowed(role)
        {
            return Err(Failure::new(
                FailureKind::FailedPrecondition,
                format!(
                    "key {key_id} is {}: it does not {}",
                    role.as_str(),
                    operation.as_str()
                ),
            ));
        }
        Ok(served.clone())
    }

    /// The signing key served under `key_id`, and the length of its curve's field.
    fn signing_key(&self, key_id: &str, operation: Operation) -> Result<(Served, usize), Failure> {
        let served = self.served(key_id, operation)?;
        let field = served.kind.field_len().ok_or_else(|| {
            Failure::new(
                FailureKind::FailedPrecondition,
                format!("key {key_id} is a key-encryption key, not a signing key"),
            )
        })?;
        Ok((served, field))
    }

    fn encryption_key(&self, key_id: &str, operation: Operation) -> Result<Served, Failure> {
        let served = self.served(key_id, operation)?;
        match served.kind {
            KeyKind::Aes256Gcm => Ok(served),
            _ => Err(Failure::new(
                FailureKind::FailedPrecondition,
                format!("key {key_id} is a signing key, not a key-encryption key"),
            )),
        }
    }

    /// `Sign`: an ECDSA signature of `data` with `key_id`, as r and s of the curve's length
    /// (IEEE P1363). With [`Digest::None`], `data` is the digest and has the curve's length;
    /// otherwise the sidecar hashes it and fits the hash to the curve as ECDSA does (its
    /// leftmost bytes, or zeros in front of a shorter one), so that the store is asked for
    /// `CKM_ECDSA` alone, which every token has.
    ///
    /// # Errors
    ///
    /// [`Failure`] for an unknown key, a key-encryption key, input it does not take, or a
    /// backend that does not answer.
    pub fn sign(&self, key_id: &str, data: &[u8], digest: Digest) -> Result<Vec<u8>, Failure> {
        check_len(data)?;
        let (served, field) = self.signing_key(key_id, Operation::Sign)?;
        let digest = match digest {
            Digest::None if data.len() == field => data.to_vec(),
            Digest::None => {
                return Err(Failure::new(
                    FailureKind::InvalidArgument,
                    "a digest has the length of the key's curve",
                ));
            }
            Digest::Sha256 => fit(&sha2::Sha256::digest(data), field),
            Digest::Sha384 => fit(&sha2::Sha384::digest(data), field),
            Digest::Sha512 => fit(&sha2::Sha512::digest(data), field),
        };
        let signature = self.backend.sign_digest(&served.label, &digest)?;
        if signature.len() != 2 * field {
            return Err(internal(
                "a signature of another length than r and s of the curve",
            ));
        }
        Ok(signature)
    }

    /// `GetPublicKey`: the public key of the signing key `key_id`.
    ///
    /// # Errors
    ///
    /// [`Failure`] for an unknown key, a key-encryption key, or a backend that does not
    /// answer.
    pub fn public_key(&self, key_id: &str) -> Result<PublicKey, Failure> {
        let (served, _) = self.signing_key(key_id, Operation::Publish)?;
        let point = self.backend.public_point(&served.label)?;
        encode_public_key(served.kind, &point)
    }

    /// `Encrypt`: AES-256-GCM of `plaintext` under `key_id`, with `associated_data`
    /// authenticated.
    ///
    /// # Errors
    ///
    /// [`Failure`] for an unknown key, a signing key, a plaintext over [`MAX_DATA_LEN`], or
    /// a backend that does not answer.
    pub fn encrypt(
        &self,
        key_id: &str,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Sealed, Failure> {
        check_len(plaintext)?;
        check_len(associated_data)?;
        let served = self.encryption_key(key_id, Operation::Encrypt)?;
        let sealed = self
            .backend
            .encrypt(&served.label, plaintext, associated_data)?;
        if sealed.iv.len() != GCM_IV_LEN || sealed.tag.len() != GCM_TAG_LEN {
            return Err(internal("an IV or tag of another length than AES-GCM's"));
        }
        Ok(sealed)
    }

    /// `Decrypt`: the plaintext of `sealed` under `key_id`, if it and `associated_data`
    /// authenticate.
    ///
    /// # Errors
    ///
    /// [`Failure`] with [`FailureKind::InvalidArgument`] for a ciphertext, IV, tag or
    /// associated data that do not authenticate; as [`HsmProxy::encrypt`] otherwise.
    pub fn decrypt(
        &self,
        key_id: &str,
        sealed: &Sealed,
        associated_data: &[u8],
    ) -> Result<Vec<u8>, Failure> {
        check_len(&sealed.ciphertext)?;
        check_len(associated_data)?;
        let served = self.encryption_key(key_id, Operation::Decrypt)?;
        if sealed.iv.len() != GCM_IV_LEN || sealed.tag.len() != GCM_TAG_LEN {
            return Err(Failure::new(
                FailureKind::InvalidArgument,
                "the IV is 12 bytes and the tag 16",
            ));
        }
        Ok(self
            .backend
            .decrypt(&served.label, sealed, associated_data)?)
    }

    /// `GetCertificate`: the certificate the store keeps under `key_id`.
    ///
    /// # Errors
    ///
    /// [`Failure`] with [`FailureKind::NotFound`] for an unknown key or one without a
    /// certificate in the store.
    pub fn certificate(&self, key_id: &str) -> Result<Certificate, Failure> {
        let (served, _) = self.signing_key(key_id, Operation::Publish)?;
        let point = self.backend.public_point(&served.label)?;
        let der = self.backend.certificate(&served.label)?.ok_or_else(|| {
            Failure::new(
                FailureKind::NotFound,
                format!("the token holds no certificate for key {key_id}"),
            )
        })?;
        // A certificate left under the label from an earlier key would be answered for this
        // one: it is given out only if it certifies the key that signs.
        let certified = x509_cert::Certificate::from_der(&der)
            .map_err(|_| internal("a certificate on the token that does not parse"))?
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes()
            == point.as_slice();
        if !certified {
            return Err(Failure::new(
                FailureKind::FailedPrecondition,
                format!("the certificate under {key_id} is for another key"),
            ));
        }
        let pem = pem(&der, "CERTIFICATE")?;
        Ok(Certificate {
            chain_pem: vec![pem.clone()],
            pem,
        })
    }

    /// The background check of the health (servers.md rule 31): whether the backend answers
    /// now, and why. Every connection being busy counts as serving: the store is answering
    /// them, and load must not take the sidecar out of service. A probe never calls this; it
    /// reads what the last check kept ([`crate::HealthState`]).
    pub fn check(&self) -> Outcome {
        match self.backend.check() {
            Ok(reason) => Outcome {
                serving: true,
                reason,
            },
            Err(e) if e.kind == BackendErrorKind::Busy => Outcome {
                serving: true,
                reason: format!("every session is busy answering others: {e}"),
            },
            Err(e) => Outcome {
                serving: false,
                reason: e.message,
            },
        }
    }

    /// What `HealthCheck` reports, with `serving` as the background check kept it.
    #[must_use]
    pub fn health(&self, serving: bool) -> Health {
        Health {
            serving,
            version: env!("CARGO_PKG_VERSION"),
            hsm_info: self.hsm_info.clone(),
        }
    }
}

fn open_all(backend: &dyn KeyBackend, keys: &KeySet) -> Result<(), StartError> {
    for spec in keys.store_keys() {
        backend.open(&spec).map_err(|e| match e.kind {
            BackendErrorKind::Missing => StartError::Missing(spec.label.clone()),
            _ => StartError::Backend(e),
        })?;
    }
    Ok(())
}

/// What a call does with a key, as far as its role decides.
#[derive(Clone, Copy)]
enum Operation {
    Sign,
    Publish,
    Encrypt,
    Decrypt,
}

impl Operation {
    /// Whether a key of `role` is used for this: the next key is only announced, the previous
    /// one only verified against or decrypted with, as a rotation needs.
    fn allowed(self, role: Role) -> bool {
        matches!(
            (self, role),
            (Operation::Publish, _)
                | (Operation::Sign | Operation::Encrypt, Role::Active)
                | (Operation::Decrypt, Role::Active | Role::Deprecated)
        )
    }

    fn as_str(self) -> &'static str {
        match self {
            Operation::Sign => "sign",
            Operation::Publish => "give out its public key",
            Operation::Encrypt => "encrypt",
            Operation::Decrypt => "decrypt",
        }
    }
}

/// `hash` as the integer ECDSA signs on a curve of `field` bytes: its leftmost `field`
/// bytes, or zeros in front of a shorter hash, which is the same integer (FIPS 186-5
/// §6.4.1, for curves of a whole number of bytes).
fn fit(hash: &[u8], field: usize) -> Vec<u8> {
    if let Some(leftmost) = hash.get(..field) {
        return leftmost.to_vec();
    }
    let mut fitted = vec![0; field.saturating_sub(hash.len())];
    fitted.extend_from_slice(hash);
    fitted
}

fn check_len(data: &[u8]) -> Result<(), Failure> {
    if data.len() > MAX_DATA_LEN {
        return Err(Failure::new(
            FailureKind::InvalidArgument,
            format!("an input is at most {MAX_DATA_LEN} bytes"),
        ));
    }
    Ok(())
}

fn internal(what: &str) -> Failure {
    Failure::new(FailureKind::Internal, what.to_owned())
}

fn pem(der: &[u8], label: &str) -> Result<String, Failure> {
    pem_rfc7468::encode_string(label, LineEnding::LF, der).map_err(|_| internal("PEM encoding"))
}

fn encode_public_key(kind: KeyKind, point: &[u8]) -> Result<PublicKey, Failure> {
    let (oid, crv, field): (ObjectIdentifier, &str, usize) = match kind {
        KeyKind::EcdsaP256 => (SECP_256_R_1, "P-256", 32),
        KeyKind::EcdsaP384 => (SECP_384_R_1, "P-384", 48),
        _ => return Err(internal("a curve the interface does not name")),
    };
    let (x, y) = match point {
        [0x04, rest @ ..] if rest.len() == 2 * field => rest.split_at(field),
        _ => return Err(internal("a public point of another form")),
    };
    let info = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: ID_EC_PUBLIC_KEY,
            parameters: Some(Any::encode_from(&oid).map_err(|_| internal("DER encoding"))?),
        },
        subject_public_key: BitString::from_bytes(point).map_err(|_| internal("DER encoding"))?,
    };
    let der = info.to_der().map_err(|_| internal("DER encoding"))?;
    Ok(PublicKey {
        pem: pem(&der, "PUBLIC KEY")?,
        der,
        jwk_json: format!(
            r#"{{"kty":"EC","crv":"{crv}","x":"{}","y":"{}"}}"#,
            Base64UrlUnpadded::encode_string(x),
            Base64UrlUnpadded::encode_string(y)
        ),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;

    use p256::ecdsa::signature::hazmat::PrehashVerifier as _;

    use super::*;
    use crate::backend::memory::{Key, MemoryBackend};

    fn spec(key_id: &str, kind: KeyKind) -> KeySpec {
        KeySpec {
            label: key_id.to_owned(),
            kind,
        }
    }

    // TEST-ONLY scalars and key, made here; they protect nothing.
    pub(crate) fn backend() -> MemoryBackend {
        let mut keys = HashMap::new();
        keys.insert(
            "sig-p256".to_owned(),
            Key::P256(p256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap()),
        );
        keys.insert(
            "sig-p384".to_owned(),
            Key::P384(p384::ecdsa::SigningKey::from_slice(&[0x22; 48]).unwrap()),
        );
        keys.insert("kek".to_owned(), Key::Aes256([0x33; 32]));
        MemoryBackend {
            keys,
            ..MemoryBackend::default()
        }
    }

    pub(crate) fn all() -> Vec<KeySpec> {
        vec![
            spec("sig-p256", KeyKind::EcdsaP256),
            spec("sig-p384", KeyKind::EcdsaP384),
            spec("kek", KeyKind::Aes256Gcm),
        ]
    }

    fn proxy() -> HsmProxy {
        HsmProxy::start(backend(), &all()).unwrap()
    }

    fn verifies(proxy: &HsmProxy, key_id: &str, hash: &[u8], signature: &[u8]) -> bool {
        let der = proxy.public_key(key_id).unwrap().der;
        let point = SubjectPublicKeyInfoOwned::from_der(&der)
            .unwrap()
            .subject_public_key
            .raw_bytes()
            .to_vec();
        match key_id {
            "sig-p256" => p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                .unwrap()
                .verify_prehash(
                    hash,
                    &p256::ecdsa::Signature::from_slice(signature).unwrap(),
                )
                .is_ok(),
            _ => p384::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                .unwrap()
                .verify_prehash(
                    hash,
                    &p384::ecdsa::Signature::from_slice(signature).unwrap(),
                )
                .is_ok(),
        }
    }

    // TEST-ONLY keys of three generations, made here; they protect nothing.
    fn generations() -> MemoryBackend {
        let mut keys = HashMap::new();
        for (generation, byte) in [(1u8, 0x41u8), (2, 0x42), (3, 0x43)] {
            keys.insert(
                format!("sig-g{generation}"),
                Key::P256(p256::ecdsa::SigningKey::from_slice(&[byte; 32]).unwrap()),
            );
            keys.insert(format!("kek-g{generation}"), Key::Aes256([byte; 32]));
        }
        MemoryBackend {
            keys,
            ..MemoryBackend::default()
        }
    }

    /// The keys file of one step of a rotation: each `key_id` by role, with the generation
    /// behind it.
    fn step(roles: &[(&str, u8)]) -> KeySet {
        let entries = roles
            .iter()
            .flat_map(|(role, generation)| {
                [
                    format!(
                        r#"{{"key_id": "sig_{role}", "label": "sig-g{generation}", "kind": "ecdsa-p256", "role": "{role}"}}"#
                    ),
                    format!(
                        r#"{{"key_id": "kek_{role}", "label": "kek-g{generation}", "kind": "aes-256-gcm", "role": "{role}"}}"#
                    ),
                ]
            })
            .collect::<Vec<_>>()
            .join(", ");
        KeySet::parse(&format!(r#"{{"keys": [{entries}]}}"#)).unwrap()
    }

    /// TASK-514: a key's role allows what a rotation needs of it and nothing more: the next
    /// key is announced (its public key given out) and used for nothing; the key in use signs,
    /// encrypts and decrypts; the previous one is still given out and still decrypts.
    #[test]
    fn task_514_a_role_allows_only_what_a_rotation_needs() {
        let proxy = HsmProxy::start_with(
            generations(),
            step(&[("future", 3), ("active", 2), ("deprecated", 1)]),
        )
        .unwrap();
        let sealed = proxy.encrypt("kek_active", b"dek", b"aad").unwrap();
        let refused = |result: Result<(), Failure>| {
            result.is_err_and(|e| e.kind == FailureKind::FailedPrecondition)
        };
        for role in ["future", "active", "deprecated"] {
            let sig = format!("sig_{role}");
            let kek = format!("kek_{role}");
            let active = role == "active";
            assert!(proxy.public_key(&sig).is_ok(), "{role} is given out");
            assert_eq!(
                refused(proxy.sign(&sig, &[0; 32], Digest::None).map(drop)),
                !active,
                "{role} signs"
            );
            assert_eq!(
                refused(proxy.encrypt(&kek, b"dek", b"aad").map(drop)),
                !active,
                "{role} encrypts"
            );
            assert_eq!(
                refused(proxy.decrypt(&kek, &sealed, b"aad").map(drop)),
                role == "future",
                "{role} decrypts"
            );
        }
        let plain = HsmProxy::start(backend(), &all()).unwrap();
        assert!(plain.sign("sig-p256", &[0; 32], Digest::None).is_ok());
        let sealed = plain.encrypt("kek", b"dek", b"aad").unwrap();
        assert_eq!(plain.decrypt("kek", &sealed, b"aad").unwrap(), b"dek");
    }

    /// TASK-514: a rotation announces, switches and retires while the proxy serves; the
    /// `key_id`s stay, the key behind them changes, and what the previous key encrypted is
    /// decrypted under `_deprecated` and no longer under `_active`.
    #[test]
    fn task_514_a_switch_moves_the_key_behind_the_same_key_ids() {
        let proxy = HsmProxy::start_with(generations(), step(&[("active", 1)])).unwrap();
        let before = proxy.encrypt("kek_active", b"dek", b"aad").unwrap();
        proxy
            .replace(step(&[("future", 2), ("active", 1)]))
            .unwrap();
        let announced = proxy.public_key("sig_future").unwrap().der;
        assert_ne!(announced, proxy.public_key("sig_active").unwrap().der);
        proxy
            .replace(step(&[("active", 2), ("deprecated", 1)]))
            .unwrap();
        assert_eq!(proxy.public_key("sig_active").unwrap().der, announced);
        assert_eq!(
            proxy.decrypt("kek_deprecated", &before, b"aad").unwrap(),
            b"dek"
        );
        assert_eq!(
            proxy
                .decrypt("kek_active", &before, b"aad")
                .unwrap_err()
                .kind,
            FailureKind::InvalidArgument
        );
        proxy.replace(step(&[("active", 2)])).unwrap();
        assert_eq!(
            proxy
                .decrypt("kek_deprecated", &before, b"aad")
                .unwrap_err()
                .kind,
            FailureKind::NotFound
        );
        assert_eq!(proxy.in_force().len(), 2);
    }

    /// TASK-514: a set of keys with one the store does not have, or has of another kind, is
    /// not taken as a whole, and the set in force goes on serving.
    #[test]
    fn task_514_a_set_that_fails_a_check_leaves_the_set_in_force() {
        let proxy = HsmProxy::start_with(generations(), step(&[("active", 1)])).unwrap();
        let in_force = proxy.in_force();
        let missing = KeySet::parse(
            r#"{"keys": [{"key_id": "sig_active", "label": "sig-g9", "kind": "ecdsa-p256", "role": "active"}]}"#,
        )
        .unwrap();
        assert!(
            matches!(proxy.replace(missing), Err(StartError::Missing(label)) if label == "sig-g9")
        );
        let other_kind = KeySet::parse(
            r#"{"keys": [{"key_id": "sig_active", "label": "kek-g2", "kind": "ecdsa-p256", "role": "active"}]}"#,
        )
        .unwrap();
        assert!(proxy.replace(other_kind).is_err());
        assert_eq!(proxy.in_force(), in_force);
        assert!(proxy.sign("sig_active", &[0; 32], Digest::None).is_ok());
    }

    /// TASK-514: calls in flight while the set is switched, again and again, are none of them
    /// refused: each finishes on the set it started with.
    #[test]
    fn task_514_calls_in_flight_are_not_refused_during_a_switch() {
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

        let proxy = Arc::new(HsmProxy::start_with(generations(), step(&[("active", 1)])).unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicU32::new(0));
        let callers: Vec<_> = (0..4)
            .map(|_| {
                let (proxy, stop, calls) =
                    (Arc::clone(&proxy), Arc::clone(&stop), Arc::clone(&calls));
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        proxy.sign("sig_active", &[7; 32], Digest::None).unwrap();
                        let sealed = proxy.encrypt("kek_active", b"dek", b"aad").unwrap();
                        // Switched in between, the key that sealed is now the deprecated one.
                        let opened = proxy
                            .decrypt("kek_active", &sealed, b"aad")
                            .or_else(|_| proxy.decrypt("kek_deprecated", &sealed, b"aad"))
                            .unwrap();
                        assert_eq!(opened, b"dek");
                        calls.fetch_add(1, Ordering::Relaxed);
                    }
                })
            })
            .collect();
        let mut switches = 0u32;
        // A caller that failed ends; the switches stop with it, and its join reports why.
        while (switches < 200 || calls.load(Ordering::Relaxed) < 2_000)
            && callers.iter().all(|caller| !caller.is_finished())
        {
            let (from, to) = if switches.is_multiple_of(2) {
                (1, 2)
            } else {
                (2, 1)
            };
            proxy
                .replace(step(&[("active", to), ("deprecated", from)]))
                .unwrap();
            switches += 1;
            std::thread::sleep(std::time::Duration::from_micros(50));
        }
        stop.store(true, Ordering::Relaxed);
        for caller in callers {
            caller.join().unwrap();
        }
    }

    /// A_28829, TASK-477: the sidecar hashes a message itself and asks the store for
    /// CKM_ECDSA alone; a hash longer or shorter than the curve is fitted as ECDSA does, so
    /// the signature verifies over the hash with an independent verifier.
    #[test]
    fn task_477_a_message_is_hashed_by_the_sidecar_and_fitted_to_the_curve() {
        let proxy = proxy();
        let message = b"a token to sign";
        for (key_id, digest, hash) in [
            (
                "sig-p256",
                Digest::Sha256,
                sha2::Sha256::digest(message).to_vec(),
            ),
            (
                "sig-p256",
                Digest::Sha384,
                sha2::Sha384::digest(message).to_vec(),
            ),
            (
                "sig-p256",
                Digest::Sha512,
                sha2::Sha512::digest(message).to_vec(),
            ),
            (
                "sig-p384",
                Digest::Sha256,
                sha2::Sha256::digest(message).to_vec(),
            ),
            (
                "sig-p384",
                Digest::Sha384,
                sha2::Sha384::digest(message).to_vec(),
            ),
            (
                "sig-p384",
                Digest::Sha512,
                sha2::Sha512::digest(message).to_vec(),
            ),
        ] {
            let signature = proxy.sign(key_id, message, digest).unwrap();
            assert_eq!(signature.len(), if key_id == "sig-p256" { 64 } else { 96 });
            assert!(
                verifies(&proxy, key_id, &hash, &signature),
                "{key_id} {digest:?}"
            );
        }
    }

    /// A_28829: with no digest algorithm the data is the digest, of the curve's length.
    #[test]
    fn a_28829_a_digest_has_the_curves_length() {
        let proxy = proxy();
        let hash = sha2::Sha256::digest(b"m");
        let signature = proxy.sign("sig-p256", &hash, Digest::None).unwrap();
        assert!(verifies(&proxy, "sig-p256", &hash, &signature));
        for (key_id, data) in [("sig-p256", &[0u8; 31][..]), ("sig-p384", &hash[..])] {
            let refused = proxy.sign(key_id, data, Digest::None).unwrap_err();
            assert_eq!(refused.kind, FailureKind::InvalidArgument, "{key_id}");
        }
    }

    /// TASK-477: input over the limit is refused before the store sees it.
    #[test]
    fn task_477_input_over_the_limit_is_refused_before_the_store() {
        let proxy = proxy();
        let large = vec![0u8; MAX_DATA_LEN + 1];
        let sealed = Sealed {
            iv: vec![0; 12],
            ciphertext: large.clone(),
            tag: vec![0; 16],
        };
        for refused in [
            proxy.sign("sig-p256", &large, Digest::Sha256).unwrap_err(),
            proxy.encrypt("kek", &large, b"").unwrap_err(),
            proxy.encrypt("kek", b"", &large).unwrap_err(),
            proxy.decrypt("kek", &sealed, b"").unwrap_err(),
        ] {
            assert_eq!(refused.kind, FailureKind::InvalidArgument);
        }
    }

    /// TASK-389 #4: a key is used for its one use only, and an unknown key is not found.
    #[test]
    fn task_389_4_a_key_is_used_for_its_one_use() {
        let proxy = proxy();
        let kinds = [
            proxy.sign("kek", &[0; 32], Digest::None).unwrap_err().kind,
            proxy.public_key("kek").unwrap_err().kind,
            proxy.certificate("kek").unwrap_err().kind,
            proxy.encrypt("sig-p256", b"x", b"").unwrap_err().kind,
        ];
        assert!(
            kinds.iter().all(|k| *k == FailureKind::FailedPrecondition),
            "{kinds:?}"
        );
        assert_eq!(
            proxy.sign("nobody", b"x", Digest::Sha256).unwrap_err().kind,
            FailureKind::NotFound
        );
    }

    /// A_28829: AES-256-GCM with associated data; a changed ciphertext, tag or associated
    /// data, or an IV or tag of another length, is an invalid argument.
    #[test]
    fn a_28829_encryption_authenticates_the_associated_data() {
        let proxy = proxy();
        let sealed = proxy.encrypt("kek", b"a data key", b"entry 7").unwrap();
        assert_eq!((sealed.iv.len(), sealed.tag.len()), (12, 16));
        assert_eq!(
            proxy.decrypt("kek", &sealed, b"entry 7").unwrap(),
            b"a data key"
        );
        let mut changed = sealed.clone();
        changed.ciphertext[0] ^= 1;
        let mut short_iv = sealed.clone();
        short_iv.iv.pop();
        for (sealed, associated_data) in [
            (&sealed, &b"entry 8"[..]),
            (&changed, &b"entry 7"[..]),
            (&short_iv, &b"entry 7"[..]),
        ] {
            let refused = proxy.decrypt("kek", sealed, associated_data).unwrap_err();
            assert_eq!(refused.kind, FailureKind::InvalidArgument);
        }
        let other = proxy.encrypt("kek", b"a data key", b"entry 7").unwrap();
        assert_ne!(other.iv, sealed.iv, "an IV is never used twice");
    }

    /// A_28829: GetPublicKey answers SubjectPublicKeyInfo in DER and PEM and a JWK with the
    /// point's coordinates.
    #[test]
    fn a_28829_the_public_key_in_three_forms() {
        let proxy = proxy();
        for (key_id, crv, field) in [("sig-p256", "P-256", 32), ("sig-p384", "P-384", 48)] {
            let key = proxy.public_key(key_id).unwrap();
            let info = SubjectPublicKeyInfoOwned::from_der(&key.der).unwrap();
            assert_eq!(info.algorithm.oid, ID_EC_PUBLIC_KEY);
            let point = info.subject_public_key.raw_bytes();
            assert!(key.pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
            let x = Base64UrlUnpadded::encode_string(&point[1..=field]);
            let y = Base64UrlUnpadded::encode_string(&point[1 + field..]);
            assert_eq!(
                key.jwk_json,
                format!(r#"{{"kty":"EC","crv":"{crv}","x":"{x}","y":"{y}"}}"#)
            );
        }
    }

    /// A_28829: a key without a certificate in the store has none to give.
    #[test]
    fn a_28829_no_certificate_is_not_found() {
        let refused = proxy().certificate("sig-p256").unwrap_err();
        assert_eq!(refused.kind, FailureKind::NotFound);
    }

    /// TASK-477: the start opens every key and stops at the first that is listed twice,
    /// missing, unfit, or of a kind the store does not offer, naming it.
    #[test]
    fn task_477_the_start_refuses_a_key_it_cannot_serve() {
        let mut twice = all();
        twice.push(spec("kek", KeyKind::Aes256Gcm));
        assert!(matches!(
            HsmProxy::start(backend(), &twice),
            Err(StartError::Duplicate(k)) if k == "kek"
        ));
        assert!(matches!(
            HsmProxy::start(backend(), &[spec("absent", KeyKind::EcdsaP256)]),
            Err(StartError::Missing(k)) if k == "absent"
        ));
        assert!(matches!(
            HsmProxy::start(backend(), &[spec("kek", KeyKind::EcdsaP256)]),
            Err(StartError::Backend(e)) if e.kind == BackendErrorKind::Unfit
        ));
        let no_gcm = MemoryBackend {
            unsupported: vec![KeyKind::Aes256Gcm],
            ..backend()
        };
        assert!(matches!(
            HsmProxy::start(no_gcm, &all()),
            Err(StartError::Backend(e)) if e.kind == BackendErrorKind::Unsupported && e.message.contains("kek")
        ));
    }

    /// servers.md rule 31: the check follows the store; every connection busy counts as
    /// serving, a store away does not, and the reason is the store's.
    #[test]
    fn servers_rule_31_the_check_follows_the_store_and_busy_is_serving() {
        let store = backend();
        let failing = std::sync::Arc::clone(&store.failing);
        let proxy = HsmProxy::start(store, &all()).unwrap();
        for (state, serving) in [
            (None, true),
            (Some(BackendErrorKind::Busy), true),
            (Some(BackendErrorKind::Unavailable), false),
            (None, true),
        ] {
            *failing.lock().unwrap() = state;
            let outcome = proxy.check();
            assert_eq!(outcome.serving, serving, "{state:?}");
            assert!(!outcome.reason.is_empty(), "{state:?}");
        }
        assert_eq!(proxy.health(false).hsm_info, "memory, for tests");
    }

    /// TASK-477: a refusal of the store keeps its kind through the core: away is
    /// unavailable, and output of the wrong form is internal.
    #[test]
    fn task_477_the_stores_refusals_keep_their_kind() {
        let away = backend();
        let failing = std::sync::Arc::clone(&away.failing);
        let proxy = HsmProxy::start(away, &all()).unwrap();
        *failing.lock().unwrap() = Some(BackendErrorKind::Unavailable);
        assert_eq!(
            proxy
                .sign("sig-p256", b"x", Digest::Sha256)
                .unwrap_err()
                .kind,
            FailureKind::Unavailable
        );
        let short = MemoryBackend {
            short_signatures: true,
            ..backend()
        };
        let proxy = HsmProxy::start(short, &all()).unwrap();
        assert_eq!(
            proxy
                .sign("sig-p256", b"x", Digest::Sha256)
                .unwrap_err()
                .kind,
            FailureKind::Internal
        );
    }
}
