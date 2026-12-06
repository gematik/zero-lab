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

//! Provisioning a development or test token: what `hsm-provision` does before `ti-hsm-pkcs11-sidecar`
//! starts, and what the conformance suites do before they run. The token is initialised
//! with TEST-ONLY PINs, and each key of the keys file that is not on it is put there, made by
//! the token at random or derived from a seed. Never in a production build (feature
//! `simulator`, servers.md rule 17): the sidecar itself finds keys and makes none.
//!
//! A key's private key and its certificate can also come from files, as a test of a client
//! that asks for a certificate needs them ([`Imports`]): the key is imported rather than made,
//! and the certificate is put beside it under its label, where `GetCertificate` finds it.
//!
//! Derived keys are what tests that compare output and several replicas of a development
//! deployment need (TASK-389 #3): every run with the same seed has the same keys. A derived
//! key is as secret as its seed. HKDF-SHA256 (RFC 5869) over the seed, with the kind and the
//! `key_id` as info; an EC scalar that is zero or not below the order is derived again with
//! a counter.

use std::collections::BTreeMap;
use std::path::Path;

use der::{Decode as _, Encode as _};
use hmac::{Hmac, KeyInit as _, Mac as _};
use p256::pkcs8::DecodePrivateKey as _;
use sha2::Sha256;

use cryptoki::types::AuthPin;

use crate::backend::{KeyKind, KeySpec};
use crate::pkcs11::{Curve, Error, Module, Token};

/// The security officer PIN of a provisioned token. TEST-ONLY: the token protects nothing.
pub const SO_PIN: &str = "so-pin-TEST-ONLY";
/// The user PIN of a provisioned token. TEST-ONLY.
pub const USER_PIN: &str = "user-pin-TEST-ONLY";

/// The salt of the extraction: names what the keys are for.
const SALT: &[u8] = b"ti-hsm-sidecar simulator TEST-ONLY";

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// HKDF-SHA256 of `len` bytes, at most 32: one block of the expansion is enough for a scalar
/// of P-256 or P-384 and for an AES-256 key.
fn hkdf(seed: &[u8; 32], info: &[&[u8]], len: usize) -> Vec<u8> {
    let prk = hmac(SALT, &[seed]);
    let mut out = Vec::with_capacity(len);
    let mut block: Vec<u8> = Vec::new();
    for counter in 1u8.. {
        let mut parts: Vec<&[u8]> = vec![&block];
        parts.extend_from_slice(info);
        let counter = [counter];
        parts.push(&counter);
        block = hmac(&prk, &parts).to_vec();
        out.extend_from_slice(&block);
        if out.len() >= len {
            break;
        }
    }
    out.truncate(len);
    out
}

/// The signing key of `key_id` on `curve`, as `seed` derives it: its scalar and its
/// uncompressed public point. `None` for a curve the simulator does not derive.
fn signing_key(seed: &[u8; 32], key_id: &str, curve: Curve) -> Option<(Vec<u8>, Vec<u8>)> {
    for attempt in 0u32.. {
        let attempt = attempt.to_be_bytes();
        let info: [&[u8]; 4] = [
            b"ecdsa/",
            curve_name(curve)?.as_bytes(),
            key_id.as_bytes(),
            &attempt,
        ];
        let scalar = hkdf(seed, &info, curve.field_len());
        let point = match curve {
            Curve::P256 => p256::SecretKey::from_slice(&scalar)
                .ok()
                .map(|key| key.public_key().to_sec1_bytes().to_vec()),
            Curve::P384 => p384::SecretKey::from_slice(&scalar)
                .ok()
                .map(|key| key.public_key().to_sec1_bytes().to_vec()),
            _ => return None,
        };
        if let Some(point) = point {
            return Some((scalar, point));
        }
    }
    None
}

/// The AES-256 key-encryption key of `key_id`, as `seed` derives it.
fn key_encryption_key(seed: &[u8; 32], key_id: &str) -> [u8; 32] {
    let mut value = [0u8; 32];
    value.copy_from_slice(&hkdf(seed, &[b"aes-256-gcm/", key_id.as_bytes()], 32));
    value
}

fn curve_name(curve: Curve) -> Option<&'static str> {
    match curve {
        Curve::P256 => Some("P-256/"),
        Curve::P384 => Some("P-384/"),
        _ => None,
    }
}

/// How a key that is not on the token is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Make {
    /// By the token, from its own random source.
    Random,
    /// Derived from the seed and the `key_id`, and put on the token.
    Derived([u8; 32]),
}

/// What a directory brings for one key: the private key to import instead of making one, and
/// the certificate to put beside the key.
#[derive(Default)]
struct Import {
    /// The scalar and the uncompressed public point.
    key: Option<(Vec<u8>, Vec<u8>)>,
    /// The DER, its subject's DER, and the public point it certifies.
    certificate: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
}

/// The keys and certificates of a directory, by `key_id`: `<key_id>.key.pem`, a PKCS#8 private
/// key (`PRIVATE KEY`) on the key's curve, and `<key_id>.crt.pem`, its X.509 certificate.
/// Either may be absent; both are for signing keys only. A name starting with a dot is
/// skipped, as Kubernetes' `..data` of a mounted Secret is.
#[derive(Default)]
pub struct Imports(BTreeMap<String, Import>);

impl Imports {
    /// How many keys the imports bring a key or a certificate for.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the imports bring nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Reads the directory `dir` for `keys`, with servers.md rule 27's check on each key file.
    /// Returns the imports and the warnings of the check, a key file others can read.
    ///
    /// # Errors
    ///
    /// A file that names no signing key of `keys` or is of neither kind, a key file group or
    /// others can write, a key not on its key's curve, a certificate whose public key is not
    /// the key file's: each named with its file, never with its content.
    pub fn read(dir: &Path, keys: &[KeySpec]) -> Result<(Imports, Vec<String>), String> {
        let mut imports = BTreeMap::<String, Import>::new();
        let mut warnings = Vec::new();
        let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        for name in names.into_iter().filter(|name| !name.starts_with('.')) {
            let path = dir.join(&name);
            let (key_id, is_key) =
                match (name.strip_suffix(".key.pem"), name.strip_suffix(".crt.pem")) {
                    (Some(key_id), _) => (key_id, true),
                    (_, Some(key_id)) => (key_id, false),
                    _ => {
                        return Err(format!(
                            "{}: neither <key_id>.key.pem nor <key_id>.crt.pem",
                            path.display()
                        ));
                    }
                };
            let curve = match keys
                .iter()
                .find(|spec| spec.key_id == key_id)
                .map(|spec| spec.kind)
            {
                Some(KeyKind::EcdsaP256) => Curve::P256,
                Some(KeyKind::EcdsaP384) => Curve::P384,
                Some(KeyKind::Aes256Gcm) => {
                    return Err(format!("{}: {key_id} is not a signing key", path.display()));
                }
                None => {
                    return Err(format!(
                        "{}: the keys file has no key {key_id}",
                        path.display()
                    ));
                }
            };
            let import = imports.entry(key_id.to_owned()).or_default();
            if is_key {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(&path)
                    .map_err(|e| format!("{}: {e}", path.display()))?
                    .permissions()
                    .mode();
                if let Some(mode) = crate::secret_mode(&path, mode)? {
                    warnings.push(format!(
                        "{}: mode {mode} lets others read the key file",
                        path.display()
                    ));
                }
                import.key = Some(
                    private_key(&read_pem(&path, "PRIVATE KEY")?, curve).ok_or_else(|| {
                        format!(
                            "{}: not a PKCS#8 key on the curve of {key_id}",
                            path.display()
                        )
                    })?,
                );
            } else {
                import.certificate = Some(
                    certificate(&read_pem(&path, "CERTIFICATE")?)
                        .ok_or_else(|| format!("{}: not an X.509 certificate", path.display()))?,
                );
            }
        }
        for (key_id, import) in &imports {
            if let (Some((_, point)), Some((_, _, certified))) = (&import.key, &import.certificate)
                && point != certified
            {
                return Err(format!(
                    "{}: the certificate of {key_id} is not for the key of {key_id}.key.pem",
                    dir.join(format!("{key_id}.crt.pem")).display()
                ));
            }
        }
        Ok((Imports(imports), warnings))
    }
}

/// The DER of the one PEM block of `path`, which must carry `label`.
fn read_pem(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let text = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    match pem_rfc7468::decode_vec(&text) {
        Ok((found, der)) if found == label => Ok(der),
        _ => Err(format!("{}: not one PEM block {label}", path.display())),
    }
}

/// The scalar and uncompressed public point of a PKCS#8 key on `curve`.
fn private_key(der: &[u8], curve: Curve) -> Option<(Vec<u8>, Vec<u8>)> {
    match curve {
        Curve::P256 => p256::SecretKey::from_pkcs8_der(der).ok().map(|key| {
            (
                key.to_bytes().to_vec(),
                key.public_key().to_sec1_bytes().to_vec(),
            )
        }),
        Curve::P384 => p384::SecretKey::from_pkcs8_der(der).ok().map(|key| {
            (
                key.to_bytes().to_vec(),
                key.public_key().to_sec1_bytes().to_vec(),
            )
        }),
        _ => None,
    }
}

/// The certificate's DER, its subject's DER, and the public key it certifies.
fn certificate(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let cert = x509_cert::Certificate::from_der(der).ok()?;
    let tbs = cert.tbs_certificate();
    let subject = tbs.subject().to_der().ok()?;
    let point = tbs
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes()
        .to_vec();
    Some((der.to_vec(), subject, point))
}

/// Initialises the token `label` with the TEST-ONLY PINs, unless a token has that label.
///
/// # Errors
///
/// As [`Module::provision`].
pub fn token(module: &Module, label: &str) -> Result<(), Error> {
    module.provision(label, &AuthPin::from(SO_PIN), &AuthPin::from(USER_PIN))
}

/// Puts each of `keys` on the token that is not there yet, made as `make` says, sensitive,
/// not extractable and for its one use. A key already there is left as it is.
///
/// # Errors
///
/// [`Error::KeyMismatch`] for a key of the label that is not of its kind; [`Error::Key`] if
/// the token refuses.
pub fn keys(token: &Token, keys: &[KeySpec], make: Make) -> Result<(), Error> {
    keys_with(token, keys, make, &Imports::default())
}

/// [`keys`], with the private keys of `imports` imported rather than made, and their
/// certificates put beside the keys.
///
/// # Errors
///
/// As [`keys`]; [`Error::KeyMismatch`] also for a key or certificate on the token that is not
/// the imported one, and for a certificate that does not certify its key.
pub fn keys_with(
    token: &Token,
    keys: &[KeySpec],
    make: Make,
    imports: &Imports,
) -> Result<(), Error> {
    for spec in keys {
        let id = spec.key_id.as_str();
        let curve = match spec.kind {
            KeyKind::EcdsaP256 => Some(Curve::P256),
            KeyKind::EcdsaP384 => Some(Curve::P384),
            KeyKind::Aes256Gcm => None,
        };
        let import = imports.0.get(id);
        let mismatch = |reason| Error::KeyMismatch {
            key: id.to_owned(),
            reason,
        };
        match (curve, make) {
            (Some(curve), make) => {
                let key = match (
                    token.find_signing_key(id, curve)?,
                    import.and_then(|i| i.key.as_ref()),
                    make,
                ) {
                    (Some(key), Some((_, point)), _) => {
                        if token.public_point(&key)? != *point {
                            return Err(mismatch(
                                "the token holds another key than the imported one",
                            ));
                        }
                        key
                    }
                    (Some(key), None, _) => key,
                    (None, Some((scalar, point)), _) => {
                        token.import_signing_key(id, curve, scalar, point)?
                    }
                    (None, None, Make::Random) => token.signing_key(id, curve)?,
                    (None, None, Make::Derived(seed)) => {
                        let (scalar, point) = signing_key(&seed, id, curve)
                            .ok_or(Error::Input("keys are derived on P-256 and P-384"))?;
                        token.import_signing_key(id, curve, &scalar, &point)?
                    }
                };
                if let Some((der, subject, certified)) = import.and_then(|i| i.certificate.as_ref())
                {
                    if token.public_point(&key)? != *certified {
                        return Err(mismatch("the imported certificate is for another key"));
                    }
                    match token.certificate(id)? {
                        Some(held) if held == *der => {}
                        Some(_) => return Err(mismatch("the token holds another certificate")),
                        None => token.import_certificate(id, der, subject)?,
                    }
                }
            }
            (None, Make::Random) => drop(token.key_encryption_key(id)?),
            (None, Make::Derived(seed)) => {
                if token.find_key_encryption_key(id)?.is_none() {
                    token.import_key_encryption_key(id, &key_encryption_key(&seed, id))?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5869 A.1 does not fit this HKDF's fixed salt, so the expansion is held to an
    /// independent computation: two blocks of HMAC-SHA256 as the RFC writes them.
    #[test]
    fn rfc_5869_the_expansion_chains_its_blocks() {
        let seed = [7u8; 32];
        let prk = hmac(SALT, &[&seed]);
        let t1 = hmac(&prk, &[b"info", &[1]]);
        let t2 = hmac(&prk, &[&t1, b"info", &[2]]);
        assert_eq!(hkdf(&seed, &[b"info"], 32), t1.to_vec());
        assert_eq!(hkdf(&seed, &[b"info"], 48), [&t1[..], &t2[..16]].concat());
    }

    /// TASK-389 #3: one seed and key_id give one key, another key_id or seed another.
    #[test]
    fn task_389_3_a_seed_derives_the_same_key_every_time() {
        let point = |seed: &[u8; 32], id: &str| signing_key(seed, id, Curve::P256).unwrap().1;
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(point(&a, "sig"), point(&a, "sig"));
        assert_ne!(point(&a, "sig"), point(&a, "other"));
        assert_ne!(point(&a, "sig"), point(&b, "sig"));
        assert_eq!(point(&a, "sig").len(), 65);
        assert_eq!(key_encryption_key(&a, "kek"), key_encryption_key(&a, "kek"));
        assert_ne!(key_encryption_key(&a, "kek"), key_encryption_key(&b, "kek"));
        assert!(signing_key(&a, "sig", Curve::BrainpoolP256r1).is_none());
    }
}
