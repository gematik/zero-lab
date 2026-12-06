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

//! The keys file, which names the keys the sidecar serves, what each is and, optionally,
//! which callers may use it; read by `ti-hsm-pkcs11-sidecar` and by `hsm-provision` alike.

use std::collections::BTreeMap;

use serde::Deserialize;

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

fn read(json: &str) -> Result<KeysFile, KeysFileError> {
    let file: KeysFile = serde_json::from_str(json).map_err(|e| KeysFileError(e.to_string()))?;
    if file.keys.is_empty() {
        return Err(KeysFileError("no keys".to_owned()));
    }
    if let Some(entry) = file.keys.iter().find(|entry| !addressable(&entry.key_id)) {
        return Err(KeysFileError(format!(
            "{:?}: a key_id is 1 to {MAX_KEY_ID_LEN} of A-Z, a-z, 0-9, '-', '.', '_' and '~'",
            entry.key_id
        )));
    }
    Ok(file)
}

/// Reads a keys file: `{"keys": [{"key_id": "…", "kind": "ecdsa-p256"}, …]}`, with the
/// kinds `ecdsa-p256`, `ecdsa-p384` and `aes-256-gcm`; an entry may add `callers` (see
/// [`parse_callers`]).
///
/// # Errors
///
/// [`KeysFileError`] for JSON of another shape, an unknown kind or field, or no keys.
pub fn parse_keys(json: &str) -> Result<Vec<KeySpec>, KeysFileError> {
    Ok(read(json)?
        .keys
        .into_iter()
        .map(|entry| KeySpec {
            key_id: entry.key_id,
            kind: match entry.kind {
                KindName::EcdsaP256 => KeyKind::EcdsaP256,
                KindName::EcdsaP384 => KeyKind::EcdsaP384,
                KindName::Aes256Gcm => KeyKind::Aes256Gcm,
            },
        })
        .collect())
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
/// [`KeysFileError`] as [`parse_keys`] has them, and for `callers` that names no identity,
/// an empty one or one twice, or a `key_id` that appears twice.
pub fn parse_callers(json: &str) -> Result<Callers, KeysFileError> {
    let mut callers = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    for entry in read(json)?.keys {
        if !seen.insert(entry.key_id.clone()) {
            return Err(KeysFileError(format!(
                "{}: key_id appears twice",
                entry.key_id
            )));
        }
        let Some(names) = entry.callers else {
            continue;
        };
        if names.is_empty() {
            return Err(KeysFileError(format!(
                "{}: callers names no identity; leave it out to admit every caller",
                entry.key_id
            )));
        }
        let mut unique = std::collections::BTreeSet::new();
        for name in &names {
            if name.trim().is_empty() || name.trim() != name {
                return Err(KeysFileError(format!(
                    "{}: an empty or padded caller",
                    entry.key_id
                )));
            }
            if !unique.insert(name) {
                return Err(KeysFileError(format!(
                    "{}: {name} is named twice",
                    entry.key_id
                )));
            }
        }
        callers.insert(entry.key_id, names);
    }
    Ok(Callers(callers))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TASK-389: a key's kind is stated, never guessed; an unknown kind or field is refused.
    #[test]
    fn task_389_the_keys_file_states_each_kind() {
        let keys = r#"{"keys": [{"key_id": "pep-sig", "kind": "ecdsa-p256"}, {"key_id": "kek-v1", "kind": "aes-256-gcm"}]}"#;
        assert_eq!(parse_keys(keys).unwrap()[1].kind, KeyKind::Aes256Gcm);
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
