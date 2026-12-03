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

//! The keys file, which names the keys the sidecar serves and what each is, read by
//! `hsm-proxy` and by `hsm-provision` alike.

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
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum KindName {
    EcdsaP256,
    EcdsaP384,
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
}

/// Reads a keys file: `{"keys": [{"key_id": "…", "kind": "ecdsa-p256"}, …]}`, with the
/// kinds `ecdsa-p256`, `ecdsa-p384` and `aes-256-gcm`.
///
/// # Errors
///
/// [`KeysFileError`] for JSON of another shape, an unknown kind or field, or no keys.
pub fn parse_keys(json: &str) -> Result<Vec<KeySpec>, KeysFileError> {
    let file: KeysFile = serde_json::from_str(json).map_err(|e| KeysFileError(e.to_string()))?;
    if file.keys.is_empty() {
        return Err(KeysFileError("no keys".to_owned()));
    }
    Ok(file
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
}
