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

//! Several sidecars that only connect to one HSM serve its keys alike (TASK-478): what one
//! signs verifies under the public key another returns, and what one encrypts another
//! decrypts. Run against running sidecars, not ones the test starts: `HSM_SIDECAR_TEST_SOCKETS`
//! names their Unix sockets, comma-separated, and `HSM_SIDECAR_KEYS_PATH` the keys file they
//! serve. `just hsm-sidecar-test-hsm` starts the test HSM, provisions it once and starts two
//! sidecars, then runs this.

#![cfg(feature = "http")]

mod support;

use base64ct::{Base64, Encoding as _};
use ecdsa::signature::hazmat::PrehashVerifier as _;
use hyper::Method;
use serde_json::{Value, json};
use sha2::Digest as _;
use support::http::bytes;
#[cfg(feature = "simulator")]
use support::http::code;
use ti_hsm_sidecar::{KeyKind, parse_keys};
use tokio::net::UnixStream;

fn sockets() -> Vec<String> {
    let sockets = std::env::var("HSM_SIDECAR_TEST_SOCKETS")
        .expect("HSM_SIDECAR_TEST_SOCKETS: the sidecars' sockets (just hsm-sidecar-test-hsm)");
    let sockets: Vec<String> = sockets.split(',').map(str::to_owned).collect();
    assert!(sockets.len() >= 2, "two sidecars or more: {sockets:?}");
    sockets
}

/// One successful request to the sidecar on `socket`.
async fn call(socket: &str, method: Method, path: &str, body: Option<Value>) -> Value {
    let stream = UnixStream::connect(socket)
        .await
        .unwrap_or_else(|e| panic!("{socket}: {e}"));
    let (status, answer) = support::http::json(stream, method, path, body).await;
    assert_eq!(status, 200, "{socket} {path}: {answer}");
    answer
}

/// TASK-478: every sidecar serves the same keys of the one HSM. A signature one makes
/// verifies under the public key each other returns; a ciphertext one makes, each other
/// decrypts.
#[test]
#[ignore = "needs running sidecars: just hsm-sidecar-test-hsm"]
fn task_478_sidecars_of_one_hsm_serve_the_same_keys() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let sockets = sockets();
    let path = std::env::var("HSM_SIDECAR_KEYS_PATH").expect("HSM_SIDECAR_KEYS_PATH");
    let keys = parse_keys(&std::fs::read_to_string(path).unwrap()).unwrap();
    let message = b"signed by one sidecar, verified with another's key";
    runtime.block_on(async {
        for key in &keys {
            let id = key.label.as_str();
            if key.kind == KeyKind::Aes256Gcm {
                let sealed = call(
                    &sockets[0],
                    Method::POST,
                    "/v1/encrypt",
                    Some(json!({
                        "keyId": id,
                        "plaintext": Base64::encode_string(b"a data key"),
                        "algorithm": "AES_256_GCM",
                        "associatedData": Base64::encode_string(b"row 1"),
                    })),
                )
                .await;
                for other in &sockets[1..] {
                    let mut opened = sealed.clone();
                    opened["keyId"] = json!(id);
                    opened["algorithm"] = json!("AES_256_GCM");
                    opened["associatedData"] = json!(Base64::encode_string(b"row 1"));
                    let plain = call(other, Method::POST, "/v1/decrypt", Some(opened)).await;
                    assert_eq!(bytes(&plain["plaintext"]), b"a data key", "{id}");
                }
                continue;
            }
            let signed = call(
                &sockets[0],
                Method::POST,
                "/v1/sign",
                Some(json!({
                    "keyId": id,
                    "data": Base64::encode_string(message),
                    "algorithm": "SHA256",
                })),
            )
            .await;
            let signature = bytes(&signed["signature"]);
            let hash = sha2::Sha256::digest(message);
            for other in &sockets[1..] {
                let key_answer = call(other, Method::GET, &format!("/v1/keys/{id}"), None).await;
                let der = bytes(&key_answer["publicKeyDer"]);
                let verified = if key.kind == KeyKind::EcdsaP256 {
                    let key = ecdsa::VerifyingKey::<p256::NistP256>::from_sec1_bytes(
                        &der[der.len() - 65..],
                    )
                    .unwrap();
                    key.verify_prehash(&hash, &ecdsa::Signature::from_slice(&signature).unwrap())
                        .is_ok()
                } else {
                    let key = ecdsa::VerifyingKey::<p384::NistP384>::from_sec1_bytes(
                        &der[der.len() - 97..],
                    )
                    .unwrap();
                    key.verify_prehash(&hash, &ecdsa::Signature::from_slice(&signature).unwrap())
                        .is_ok()
                };
                assert!(verified, "{id}");
            }
        }
    });
}

#[cfg(feature = "simulator")]
/// A request whose answer the caller judges, refusals included.
async fn answer(socket: &str, method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
    let stream = UnixStream::connect(socket)
        .await
        .unwrap_or_else(|e| panic!("{socket}: {e}"));
    support::http::json(stream, method, path, body).await
}

#[cfg(feature = "simulator")]
/// Waits until every sidecar answers a `GET` of `path` as `settled` has it, as each reads the
/// keys file again on its own interval.
async fn settle(sockets: &[String], path: &str, settled: impl Fn(&(u16, Value)) -> bool) {
    for socket in sockets {
        let mut last = None;
        for _ in 0..100 {
            let answered = answer(socket, Method::GET, path, None).await;
            if settled(&answered) {
                last = None;
                break;
            }
            last = Some(answered);
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        assert!(last.is_none(), "{socket} {path} did not switch: {last:?}");
    }
}

/// Two generations of a signing key and a key-encryption key put on the test HSM's token.
#[cfg(feature = "simulator")]
fn provision_generations() {
    use cryptoki::types::AuthPin;
    use ti_hsm_sidecar::provision::{self, Make};
    use ti_hsm_sidecar::{KeySpec, Module};

    let module = Module::load(std::path::Path::new(
        &std::env::var("TI_HSM_PKCS11_MODULE_PATH").expect("TI_HSM_PKCS11_MODULE_PATH"),
    ))
    .unwrap();
    let token = module
        .open("test-hsm", &AuthPin::from(provision::USER_PIN))
        .unwrap();
    let generations: Vec<KeySpec> = (1..=2)
        .flat_map(|g| {
            [
                KeySpec {
                    label: format!("rotation-sig-g{g}"),
                    kind: KeyKind::EcdsaP256,
                },
                KeySpec {
                    label: format!("rotation-kek-g{g}"),
                    kind: KeyKind::Aes256Gcm,
                },
            ]
        })
        .collect();
    provision::keys(&token, &generations, Make::Random).unwrap();
}

/// The sidecars' keys file, rewritten for each step of a rotation and put back at the end.
#[cfg(feature = "simulator")]
struct KeysFile {
    dir: std::path::PathBuf,
    original: String,
}

#[cfg(feature = "simulator")]
impl KeysFile {
    fn new() -> KeysFile {
        let dir = std::path::PathBuf::from(
            std::env::var("HSM_SIDECAR_TEST_KEYS_DIR")
                .expect("HSM_SIDECAR_TEST_KEYS_DIR: the directory of the sidecars' keys file"),
        );
        let original = std::fs::read_to_string(dir.join("keys.json")).unwrap();
        KeysFile { dir, original }
    }

    /// The keys served before, and the rotation's `key_id`s by role, each with its generation.
    fn step(&self, roles: &[(&str, u8)]) {
        let mut keys: Value = serde_json::from_str(&self.original).unwrap();
        let entries = keys["keys"].as_array_mut().unwrap();
        for (role, g) in roles {
            for (name, kind) in [("sig", "ecdsa-p256"), ("kek", "aes-256-gcm")] {
                entries.push(json!({
                    "key_id": format!("rotation-{name}-{role}"),
                    "label": format!("rotation-{name}-g{g}"),
                    "kind": kind,
                    "role": role,
                }));
            }
        }
        self.write(&keys.to_string());
    }

    // Written beside it and renamed over it, so that a sidecar never reads half a file.
    fn write(&self, json: &str) {
        let next = self.dir.join(".keys.json.next");
        std::fs::write(&next, json).unwrap();
        std::fs::rename(&next, self.dir.join("keys.json")).unwrap();
    }
}

#[cfg(feature = "simulator")]
impl Drop for KeysFile {
    fn drop(&mut self) {
        self.write(&self.original);
    }
}

/// TASK-514, TASK-513 #3: sidecars that share an HSM follow a rotation while they serve. The
/// next generation is provisioned and announced, made the one in use with the previous one
/// deprecated, and the previous one retired, each step by rewriting the keys file in the
/// directory the sidecars mount; the `key_id`s stay, and no sidecar is restarted for it (the
/// recipe checks their start times).
#[cfg(feature = "simulator")]
#[test]
#[ignore = "needs running sidecars and their keys file: just hsm-sidecar-test-hsm"]
fn task_514_running_sidecars_follow_a_rotation_without_a_restart() {
    let sockets = sockets();
    provision_generations();
    let keys = KeysFile::new();
    let sign = |key_id: &str| json!({"keyId": key_id, "data": Base64::encode_string(b"rotated"), "algorithm": "SHA256"});
    let aad = Base64::encode_string(b"row 1");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        keys.step(&[("active", 1)]);
        settle(&sockets, "/v1/keys/rotation-sig-active", |a| a.0 == 200).await;
        let before = call(
            &sockets[0],
            Method::POST,
            "/v1/encrypt",
            Some(
                json!({"keyId": "rotation-kek-active", "algorithm": "AES_256_GCM",
                "plaintext": Base64::encode_string(b"a data key"), "associatedData": aad}),
            ),
        )
        .await;
        let old = call(
            &sockets[0],
            Method::GET,
            "/v1/keys/rotation-sig-active",
            None,
        )
        .await;

        keys.step(&[("future", 2), ("active", 1)]);
        settle(&sockets, "/v1/keys/rotation-sig-future", |a| a.0 == 200).await;
        let announced = call(
            &sockets[1],
            Method::GET,
            "/v1/keys/rotation-sig-future",
            None,
        )
        .await;
        assert_ne!(announced["publicKeyDer"], old["publicKeyDer"]);
        for socket in &sockets {
            let refused = answer(
                socket,
                Method::POST,
                "/v1/sign",
                Some(sign("rotation-sig-future")),
            )
            .await;
            assert_eq!(
                code(&refused),
                9,
                "{socket}: the next key does not sign yet"
            );
            call(
                socket,
                Method::POST,
                "/v1/sign",
                Some(sign("rotation-sig-active")),
            )
            .await;
        }

        keys.step(&[("active", 2), ("deprecated", 1)]);
        let new = announced["publicKeyDer"].clone();
        settle(&sockets, "/v1/keys/rotation-sig-active", |a| {
            a.0 == 200 && a.1["publicKeyDer"] == new
        })
        .await;
        for socket in &sockets {
            let mut sealed = before.clone();
            sealed["keyId"] = json!("rotation-kek-deprecated");
            sealed["algorithm"] = json!("AES_256_GCM");
            sealed["associatedData"] = json!(aad);
            let plain = call(socket, Method::POST, "/v1/decrypt", Some(sealed)).await;
            assert_eq!(bytes(&plain["plaintext"]), b"a data key", "{socket}");
            let refused = answer(
                socket,
                Method::POST,
                "/v1/sign",
                Some(sign("rotation-sig-deprecated")),
            )
            .await;
            assert_eq!(
                code(&refused),
                9,
                "{socket}: the previous key no longer signs"
            );
        }

        keys.step(&[("active", 2)]);
        settle(&sockets, "/v1/keys/rotation-sig-deprecated", |a| a.0 != 200).await;
        for socket in &sockets {
            let gone = answer(
                socket,
                Method::GET,
                "/v1/keys/rotation-sig-deprecated",
                None,
            )
            .await;
            assert_eq!(code(&gone), 5, "{socket}: the retired key is not served");
        }
    });
}
