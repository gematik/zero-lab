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

//! The keys file, which names the keys the sidecar serves, what each is, where it is in the
//! store, which callers may use it and, while a key is rotated, its role; read by
//! `ti-hsm-pkcs11-sidecar` and by `hsm-provision` alike.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::backend::{KeyKind, KeySpec};

/// What is wrong with a keys file.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct KeysFileError(String);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysFile {
    keys: Vec<KeyEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyEntry {
    key_id: String,
    kind: KindName,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    role: Option<Role>,
    #[serde(default)]
    callers: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum KindName {
    EcdsaP256,
    EcdsaP384,
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
}

/// The role of a `key_id` while its key is rotated: the callers keep naming the same three
/// `key_id`s, and a rotation changes which key in the store stands behind each. A rotation
/// announces the next key first, switches, and keeps the previous one only as long as data
/// or tokens made with it remain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// The next key, announced: its public key is given out, nothing is signed, encrypted or
    /// decrypted with it.
    Future,
    /// The key in use: signs, or encrypts and decrypts.
    Active,
    /// The previous key: its public key is still given out and it still decrypts, but it
    /// signs and encrypts nothing.
    Deprecated,
}

impl Role {
    /// The role's name in the keys file.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Future => "future",
            Role::Active => "active",
            Role::Deprecated => "deprecated",
        }
    }
}

/// A key as the sidecar serves it under a `key_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Served {
    /// The key's label in the store (`CKA_LABEL`): the `key_id` unless the entry names another.
    pub label: String,
    /// What the key is.
    pub kind: KeyKind,
    /// Its role while it is rotated; `None` for a key that is not.
    pub role: Option<Role>,
}

/// The longest `key_id`: gemSpec_ZETA A_28831's `[Komponente]-[Zweck]-[Algorithmus]-[Version]`
/// fits many times over.
pub const MAX_KEY_ID_LEN: usize = 128;

/// Whether `key_id` is one the sidecar serves: 1 to [`MAX_KEY_ID_LEN`] of RFC 3986's unreserved
/// characters. It is a path segment of the HTTP mapping (`/v1/keys/{key_id}`), and transcoders
/// differ in how they decode an escaped one, so a key that needs escaping is not served at all.
#[must_use]
pub fn addressable(key_id: &str) -> bool {
    (1..=MAX_KEY_ID_LEN).contains(&key_id.len())
        && key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// The keys the sidecar serves, as one keys file names them: checked as a whole and replaced
/// as a whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySet {
    keys: BTreeMap<String, Served>,
    callers: Callers,
    digest: String,
}

impl KeySet {
    /// Reads a keys file: `{"keys": [{"key_id": "…", "kind": "ecdsa-p256"}, …]}`, with the
    /// kinds `ecdsa-p256`, `ecdsa-p384` and `aes-256-gcm`. An entry may add `label`, the key's
    /// label in the store if it is not the `key_id`; `role`, `future`, `active` or
    /// `deprecated` while the key is rotated; and `callers` (see [`Callers`]).
    ///
    /// # Errors
    ///
    /// [`KeysFileError`] for JSON of another shape, an unknown kind, role or field, no keys, a
    /// `key_id` that needs escaping or appears twice, a label two entries name, or `callers`
    /// that names no identity, an empty or padded one, or one twice.
    pub fn parse(json: &str) -> Result<KeySet, KeysFileError> {
        let file: KeysFile =
            serde_json::from_str(json).map_err(|e| KeysFileError(e.to_string()))?;
        if file.keys.is_empty() {
            return Err(KeysFileError("no keys".to_owned()));
        }
        let mut keys = BTreeMap::new();
        let mut labels = BTreeSet::new();
        let mut callers = BTreeMap::new();
        for entry in file.keys {
            if !addressable(&entry.key_id) {
                return Err(KeysFileError(format!(
                    "{:?}: a key_id is 1 to {MAX_KEY_ID_LEN} of A-Z, a-z, 0-9, '-', '.', '_' and '~'",
                    entry.key_id
                )));
            }
            if keys.contains_key(&entry.key_id) {
                return Err(KeysFileError(format!(
                    "{}: key_id appears twice",
                    entry.key_id
                )));
            }
            let label = entry.label.unwrap_or_else(|| entry.key_id.clone());
            if label.is_empty() || label.trim() != label {
                return Err(KeysFileError(format!(
                    "{}: an empty or padded label",
                    entry.key_id
                )));
            }
            // One key in the store behind two key_ids would let a rotation that moves one of
            // them leave the other on the old key unseen.
            if !labels.insert(label.clone()) {
                return Err(KeysFileError(format!(
                    "{}: the label {label} is named by another key_id too",
                    entry.key_id
                )));
            }
            if let Some(names) = entry.callers {
                callers.insert(entry.key_id.clone(), checked_callers(&entry.key_id, names)?);
            }
            keys.insert(
                entry.key_id,
                Served {
                    label,
                    kind: match entry.kind {
                        KindName::EcdsaP256 => KeyKind::EcdsaP256,
                        KindName::EcdsaP384 => KeyKind::EcdsaP384,
                        KindName::Aes256Gcm => KeyKind::Aes256Gcm,
                    },
                    role: entry.role,
                },
            );
        }
        Ok(KeySet {
            keys,
            callers: Callers(callers),
            digest: digest(json),
        })
    }

    /// The keys `specs` names, each served under its label as `key_id`, not rotated and for
    /// every caller.
    ///
    /// # Errors
    ///
    /// [`KeysFileError`] for a `key_id` that needs escaping or appears twice. Unlike a keys
    /// file, `specs` may be empty: a proxy started without keys serves none.
    pub fn of(specs: &[KeySpec]) -> Result<KeySet, KeysFileError> {
        let mut keys = BTreeMap::new();
        let mut digest = Sha256::new();
        for spec in specs {
            if !addressable(&spec.label) {
                return Err(KeysFileError(format!(
                    "{:?}: a key_id is 1 to {MAX_KEY_ID_LEN} of A-Z, a-z, 0-9, '-', '.', '_' and '~'",
                    spec.label
                )));
            }
            let served = Served {
                label: spec.label.clone(),
                kind: spec.kind,
                role: None,
            };
            if keys.insert(spec.label.clone(), served).is_some() {
                return Err(KeysFileError(format!(
                    "{}: key_id appears twice",
                    spec.label
                )));
            }
            digest.update(spec.label.as_bytes());
            digest.update([0]);
        }
        Ok(KeySet {
            keys,
            callers: Callers::default(),
            digest: hex(&digest.finalize()),
        })
    }

    /// The key served under `key_id`.
    #[must_use]
    pub fn get(&self, key_id: &str) -> Option<&Served> {
        self.keys.get(key_id)
    }

    /// Every `key_id` with its key, in the order of the `key_id`s.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Served)> {
        self.keys
            .iter()
            .map(|(key_id, served)| (key_id.as_str(), served))
    }

    /// How many `key_id`s are served.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether no key is served; never, for a set that parsed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The keys in the store this set needs, each once, by label.
    #[must_use]
    pub fn store_keys(&self) -> Vec<KeySpec> {
        self.keys
            .values()
            .map(|served| KeySpec {
                label: served.label.clone(),
                kind: served.kind,
            })
            .collect()
    }

    /// The callers each restricted key is for.
    #[must_use]
    pub fn callers(&self) -> &Callers {
        &self.callers
    }

    /// The SHA-256 of the keys file, in hex: what an operator compares across instances to
    /// see that each has the same set in force.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// The SHA-256 of a keys file's text, in hex, as [`KeySet::digest`] reports it.
#[must_use]
pub fn digest(json: &str) -> String {
    hex(&Sha256::digest(json.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn checked_callers(key_id: &str, names: Vec<String>) -> Result<Vec<String>, KeysFileError> {
    if names.is_empty() {
        return Err(KeysFileError(format!(
            "{key_id}: callers names no identity; leave it out to admit every caller"
        )));
    }
    let mut unique = BTreeSet::new();
    for name in &names {
        if name.trim().is_empty() || name.trim() != name {
            return Err(KeysFileError(format!(
                "{key_id}: an empty or padded caller"
            )));
        }
        if !unique.insert(name) {
            return Err(KeysFileError(format!("{key_id}: {name} is named twice")));
        }
    }
    Ok(names)
}

/// The keys in the store a keys file needs, each once, by label: what `hsm-provision` puts on
/// a token.
///
/// # Errors
///
/// [`KeysFileError`] as [`KeySet::parse`] has them.
pub fn parse_keys(json: &str) -> Result<Vec<KeySpec>, KeysFileError> {
    Ok(KeySet::parse(json)?.store_keys())
}

/// The identities that may use each key whose entry restricts it (gemSpec_ZETA A_28830):
/// a key without `callers` is for every caller the listener admits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Callers(BTreeMap<String, Vec<String>>);

impl Callers {
    /// Whether any key is restricted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether a caller that is every identity in `names` may use `key_id`.
    #[must_use]
    pub fn admits(&self, key_id: &str, names: &[String]) -> bool {
        self.0
            .get(key_id)
            .is_none_or(|callers| names.iter().any(|name| callers.contains(name)))
    }

    /// Every identity named, each once.
    pub fn identities(&self) -> impl Iterator<Item = &str> {
        let mut all: Vec<&str> = self.0.values().flatten().map(String::as_str).collect();
        all.sort_unstable();
        all.dedup();
        all.into_iter()
    }
}

/// Reads the `callers` of a keys file: per entry, the identities (DNS names or URIs, such
/// as SPIFFE IDs, of a client certificate) that may use the key.
///
/// # Errors
///
/// [`KeysFileError`] as [`KeySet::parse`] has them.
pub fn parse_callers(json: &str) -> Result<Callers, KeysFileError> {
    Ok(KeySet::parse(json)?.callers)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TASK-389: a key's kind is stated, never guessed; an unknown kind or field is refused.
    #[test]
    fn task_389_the_keys_file_states_each_kind() {
        let keys = r#"{"keys": [{"key_id": "pep-sig", "kind": "ecdsa-p256"}, {"key_id": "kek-v1", "kind": "aes-256-gcm"}]}"#;
        assert_eq!(
            KeySet::parse(keys).unwrap().get("kek-v1").unwrap().kind,
            KeyKind::Aes256Gcm
        );
        for bad in [
            r#"{"keys": []}"#,
            r#"{"keys": [{"key_id": "a", "kind": "rsa-2048"}]}"#,
            r#"{"keys": [{"key_id": "a", "kind": "ecdsa-p256", "curve": "p256"}]}"#,
            r#"{"keys": [{"key_id": "a"}]}"#,
        ] {
            assert!(parse_keys(bad).is_err(), "{bad}");
        }
    }

    /// A_28830: a key can be restricted to named callers; one without `callers` is for every
    /// caller; a list that names nobody, a padded name or a name twice is refused.
    #[test]
    fn a_28830_the_keys_file_names_the_callers_of_a_key() {
        let keys = r#"{"keys": [
            {"key_id": "pep-sig", "kind": "ecdsa-p256", "callers": ["spiffe://zeta/pep"]},
            {"key_id": "kek-v1", "kind": "aes-256-gcm"}]}"#;
        assert_eq!(parse_keys(keys).unwrap().len(), 2);
        let callers = parse_callers(keys).unwrap();
        let pep = ["spiffe://zeta/pep".to_owned()];
        let pdp = ["spiffe://zeta/pdp".to_owned(), "pdp.zeta.svc".to_owned()];
        assert!(callers.admits("pep-sig", &pep));
        assert!(!callers.admits("pep-sig", &pdp));
        assert!(!callers.admits("pep-sig", &[]));
        assert!(callers.admits("kek-v1", &pdp));
        assert_eq!(
            callers.identities().collect::<Vec<_>>(),
            ["spiffe://zeta/pep"]
        );
        assert!(
            parse_callers(r#"{"keys": [{"key_id": "a", "kind": "ecdsa-p256"}]}"#)
                .unwrap()
                .is_empty()
        );
        for bad in [
            r#"{"keys": [{"key_id": "a", "kind": "ecdsa-p256", "callers": []}]}"#,
            r#"{"keys": [{"key_id": "a", "kind": "ecdsa-p256", "callers": [" x"]}]}"#,
            r#"{"keys": [{"key_id": "a", "kind": "ecdsa-p256", "callers": ["x", "x"]}]}"#,
            r#"{"keys": [{"key_id": "a", "kind": "ecdsa-p256", "callers": "x"}]}"#,
            r#"{"keys": [{"key_id": "a", "kind": "ecdsa-p256"}, {"key_id": "a", "kind": "aes-256-gcm"}]}"#,
        ] {
            assert!(parse_callers(bad).is_err(), "{bad}");
        }
    }

    /// TASK-514: a key under rotation is served under the `key_id` of its role, with the
    /// label of its generation in the store; without a label the `key_id` is the label. A
    /// label behind two `key_id`s, an empty or padded label and an unknown role are refused,
    /// and the digest names the file's text.
    #[test]
    fn task_514_the_keys_file_maps_a_key_id_to_a_label_and_a_role() {
        let keys = r#"{"keys": [
            {"key_id": "kek-active", "label": "kek-g2", "kind": "aes-256-gcm", "role": "active"},
            {"key_id": "kek-deprecated", "label": "kek-g1", "kind": "aes-256-gcm", "role": "deprecated"},
            {"key_id": "pep-sig", "kind": "ecdsa-p256"}]}"#;
        let set = KeySet::parse(keys).unwrap();
        let active = set.get("kek-active").unwrap();
        assert_eq!(
            (active.label.as_str(), active.role),
            ("kek-g2", Some(Role::Active))
        );
        assert_eq!(
            set.get("kek-deprecated").unwrap().role,
            Some(Role::Deprecated)
        );
        let plain = set.get("pep-sig").unwrap();
        assert_eq!((plain.label.as_str(), plain.role), ("pep-sig", None));
        let mut labels: Vec<_> = set.store_keys().into_iter().map(|k| k.label).collect();
        labels.sort();
        assert_eq!(labels, ["kek-g1", "kek-g2", "pep-sig"]);
        assert_eq!(set.digest(), digest(keys));
        assert_eq!(set.digest().len(), 64);
        for bad in [
            r#"{"keys": [{"key_id": "a", "label": "x", "kind": "ecdsa-p256"}, {"key_id": "b", "label": "x", "kind": "ecdsa-p256"}]}"#,
            r#"{"keys": [{"key_id": "a", "kind": "ecdsa-p256"}, {"key_id": "b", "label": "a", "kind": "ecdsa-p256"}]}"#,
            r#"{"keys": [{"key_id": "a", "label": "", "kind": "ecdsa-p256"}]}"#,
            r#"{"keys": [{"key_id": "a", "label": " x", "kind": "ecdsa-p256"}]}"#,
            r#"{"keys": [{"key_id": "a", "kind": "ecdsa-p256", "role": "next"}]}"#,
        ] {
            assert!(KeySet::parse(bad).is_err(), "{bad}");
        }
    }

    /// HP-5 (docs/http-profile.md): a key the sidecar serves has a key_id of unreserved
    /// characters only, so that `/v1/keys/{key_id}` reaches it without escaping; the keys file
    /// refuses any other at start.
    #[test]
    fn hp_5_the_keys_file_refuses_a_key_id_that_needs_escaping() {
        let long = "a".repeat(MAX_KEY_ID_LEN);
        assert!(addressable("zeta-pep-es256-2026.12~1_a"));
        assert!(addressable(&long));
        for bad in [
            "",
            "with space",
            "a/b",
            "a%2Fb",
            "ä",
            "a?b",
            &format!("{long}a"),
        ] {
            assert!(!addressable(bad), "{bad:?}");
            let file = format!(
                r#"{{"keys": [{{"key_id": {}, "kind": "ecdsa-p256"}}]}}"#,
                serde_json::Value::from(bad)
            );
            let refused = parse_keys(&file).unwrap_err().to_string();
            assert!(refused.contains("a key_id is"), "{bad:?}: {refused}");
        }
    }
}
