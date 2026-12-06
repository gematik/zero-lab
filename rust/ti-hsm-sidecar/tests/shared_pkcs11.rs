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
            let id = key.key_id.as_str();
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
