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

//! The interface of the HSM proxy (gemSpec_ZETA A_28829) in its HTTP mapping end to end:
//! JSON over the Unix socket, against the sidecar on a software token.
//!
//! Gated like the token suite: `just hsm-sidecar-softhsm2` sets `TI_HSM_PKCS11_MODULE_PATH` and
//! a fresh `SOFTHSM2_CONF`. The token is provisioned with TEST-ONLY PINs and the keys are made
//! on it.

#![cfg(feature = "http")]

mod support;

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64ct::{Base64, Encoding as _};
use cryptoki::types::AuthPin;
use ecdsa::signature::hazmat::PrehashVerifier as _;
use hyper::Method;
use serde_json::{Value, json};
use sha2::Digest as _;
use support::http::{bytes, code};
use ti_hsm_sidecar::provision::{self, Make};
use ti_hsm_sidecar::transport::http::{Target, probe};
use ti_hsm_sidecar::{HsmProxy, Iv, KeyKind, KeySpec, Module, Pkcs11Backend};
use tokio::net::UnixStream;

const TOKEN: &str = "ti-hsm-sidecar-http";

/// A runtime, the sidecar on its socket in it, and the socket's path; started once.
fn started() -> &'static (tokio::runtime::Runtime, PathBuf, Module) {
    static STARTED: OnceLock<(tokio::runtime::Runtime, PathBuf, Module)> = OnceLock::new();
    STARTED.get_or_init(|| {
        let path = std::env::var_os("TI_HSM_PKCS11_MODULE_PATH")
            .map(PathBuf::from)
            .expect(
                "TI_HSM_PKCS11_MODULE_PATH: the PKCS#11 module to drive (just hsm-sidecar-softhsm2)",
            );
        let pin = AuthPin::from(provision::USER_PIN);
        let module = Module::load(&path).expect("the module loads");
        provision::token(&module, TOKEN).expect("the token is provisioned");
        let pool = module
            .pool(TOKEN, &pin, std::num::NonZeroUsize::new(4).unwrap())
            .expect("a pool");
        let keys = [
            ("sig-p256", KeyKind::EcdsaP256),
            ("sig-p384", KeyKind::EcdsaP384),
            ("kek-v1", KeyKind::Aes256Gcm),
        ]
        .map(|(key_id, kind)| KeySpec {
            key_id: key_id.to_owned(),
            kind,
        });
        provision::keys(&module.open(TOKEN, &pin).unwrap(), &keys, Make::Random)
            .expect("the keys are on the token");
        let backend = Pkcs11Backend::new(
            pool,
            Duration::from_secs(5),
            Iv::Random,
            module.describe().unwrap(),
        );
        let proxy = HsmProxy::start(backend, &keys).expect("the keys are on the token");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let socket =
            std::env::temp_dir().join(format!("ti-hsm-sidecar-{}.sock", std::process::id()));
        let serving = socket.clone();
        runtime.spawn(async move {
            ti_hsm_sidecar::transport::http::serve(
                Arc::new(proxy),
                ti_hsm_sidecar::transport::Listener::Unix(serving),
                Duration::from_millis(200),
                |_: &ti_hsm_sidecar::Change| {},
                std::future::pending(),
            )
            .await
            .expect("the server runs");
        });
        runtime.block_on(async {
            for _ in 0..100 {
                if UnixStream::connect(&socket).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        (runtime, socket, module)
    })
}

/// One request to the sidecar.
fn call(method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
    let (runtime, socket, _) = started();
    runtime.block_on(async {
        let stream = UnixStream::connect(socket)
            .await
            .expect("the socket answers");
        support::http::json(stream, method, path, body).await
    })
}

fn point(key_id: &str) -> Vec<u8> {
    let (status, key) = call(Method::GET, &format!("/v1/keys/{key_id}"), None);
    assert_eq!(status, 200, "{key}");
    let der = bytes(&key["publicKeyDer"]);
    // SubjectPublicKeyInfo ends with the uncompressed point in its BIT STRING.
    let len = if key_id == "sig-p256" { 65 } else { 97 };
    der[der.len() - len..].to_vec()
}

/// A_28829 Sign: a signature over a digest (NONE) and over data the token hashes, r and s
/// of the curve's length (IEEE P1363), verifies with another implementation against the
/// key GetPublicKey returns.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn a_28829_sign_returns_r_and_s_that_verify_against_get_public_key() {
    let p256 = point("sig-p256");
    let p384 = point("sig-p384");
    let message = b"signed through the HSM sidecar";
    for (key_id, algorithm, data, digest) in [
        (
            "sig-p256",
            "NONE",
            sha2::Sha256::digest(message).to_vec(),
            sha2::Sha256::digest(message).to_vec(),
        ),
        (
            "sig-p256",
            "SHA256",
            message.to_vec(),
            sha2::Sha256::digest(message).to_vec(),
        ),
        (
            "sig-p384",
            "NONE",
            sha2::Sha384::digest(message).to_vec(),
            sha2::Sha384::digest(message).to_vec(),
        ),
        (
            "sig-p384",
            "SHA384",
            message.to_vec(),
            sha2::Sha384::digest(message).to_vec(),
        ),
    ] {
        let (status, response) = call(
            Method::POST,
            "/v1/sign",
            Some(
                json!({"keyId": key_id, "data": Base64::encode_string(&data), "algorithm": algorithm}),
            ),
        );
        assert_eq!(status, 200, "{response}");
        assert_eq!(response["keyId"], key_id);
        let signature = bytes(&response["signature"]);
        let verified = if key_id == "sig-p256" {
            let key = ecdsa::VerifyingKey::<p256::NistP256>::from_sec1_bytes(&p256).unwrap();
            let signature = ecdsa::Signature::<p256::NistP256>::from_slice(&signature).unwrap();
            key.verify_prehash(&digest, &signature).is_ok()
        } else {
            let key = ecdsa::VerifyingKey::<p384::NistP384>::from_sec1_bytes(&p384).unwrap();
            let signature = ecdsa::Signature::<p384::NistP384>::from_slice(&signature).unwrap();
            key.verify_prehash(&digest, &signature).is_ok()
        };
        assert!(verified, "{key_id} {algorithm}");
    }
}

/// A_28829 GetPublicKey: the same key as PEM, DER and JWK, and the JWK names its curve.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn a_28829_get_public_key_returns_pem_der_and_jwk_of_one_key() {
    let (status, key) = call(Method::GET, "/v1/keys/sig-p384", None);
    assert_eq!(status, 200, "{key}");
    let pem = key["publicKeyPem"].as_str().unwrap();
    let der_field = bytes(&key["publicKeyDer"]);
    let (label, der) = pem_rfc7468::decode_vec(pem.as_bytes()).unwrap();
    assert_eq!(label, "PUBLIC KEY");
    assert_eq!(der, der_field);
    // SEQUENCE { SEQUENCE { id-ecPublicKey, secp384r1 }, BIT STRING { 0x04 x y } }
    let header = [
        0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05,
        0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
    ];
    let (prefix, point) = der.split_at(header.len());
    assert_eq!(prefix, header);
    assert!(p384::PublicKey::from_sec1_bytes(point).is_ok());
    let jwk_json = key["jwkJson"].as_str().unwrap();
    let jwk: Value = serde_json::from_str(jwk_json).unwrap();
    let coordinate =
        |name: &str| base64ct::Base64UrlUnpadded::decode_vec(jwk[name].as_str().unwrap()).unwrap();
    assert_eq!(jwk["kty"], "EC");
    assert_eq!([coordinate("x"), coordinate("y")].concat(), point[1..]);
    assert!(jwk_json.contains(r#""crv":"P-384""#), "{jwk_json}");
}

/// A_28829 Encrypt and Decrypt: AES-256-GCM with associated data, the IV and tag returned
/// apart; another associated data, a changed tag or a changed ciphertext is refused with
/// INVALID_ARGUMENT, and nothing of the plaintext comes back.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn a_28829_encrypt_and_decrypt_authenticate_the_associated_data() {
    let plaintext = b"a data-encryption key, 32 bytes!";
    let (status, sealed) = call(
        Method::POST,
        "/v1/encrypt",
        Some(json!({
            "keyId": "kek-v1",
            "plaintext": Base64::encode_string(plaintext),
            "algorithm": "AES_256_GCM",
            "associatedData": Base64::encode_string(b"row 17"),
        })),
    );
    assert_eq!(status, 200, "{sealed}");
    let (iv, tag, ciphertext) = (
        bytes(&sealed["iv"]),
        bytes(&sealed["tag"]),
        bytes(&sealed["ciphertext"]),
    );
    assert_eq!((iv.len(), tag.len(), ciphertext.len()), (12, 16, 32));
    let decrypt = |aad: &[u8], tag: &[u8], ciphertext: &[u8]| {
        json!({
            "keyId": "kek-v1",
            "ciphertext": Base64::encode_string(ciphertext),
            "algorithm": "AES_256_GCM",
            "iv": Base64::encode_string(&iv),
            "tag": Base64::encode_string(tag),
            "associatedData": Base64::encode_string(aad),
        })
    };
    let (status, opened) = call(
        Method::POST,
        "/v1/decrypt",
        Some(decrypt(b"row 17", &tag, &ciphertext)),
    );
    assert_eq!(status, 200, "{opened}");
    assert_eq!(bytes(&opened["plaintext"]), plaintext);
    let mut changed_tag = tag.clone();
    changed_tag[0] ^= 1;
    let mut changed_ciphertext = ciphertext.clone();
    changed_ciphertext[0] ^= 1;
    for request in [
        decrypt(b"row 18", &tag, &ciphertext),
        decrypt(b"row 17", &changed_tag, &ciphertext),
        decrypt(b"row 17", &tag, &changed_ciphertext),
    ] {
        let answer = call(Method::POST, "/v1/decrypt", Some(request));
        assert_eq!(code(&answer), 3);
        assert!(answer.1.get("plaintext").is_none());
    }
}

/// A_28820, HP-5: what does not fit the operation is refused before the token sees it: an
/// unknown key, a key of the other use, a digest of another length than the curve's, an
/// algorithm left UNSPECIFIED or one the proto does not define, a key_id the sidecar cannot
/// serve, an input over the limit.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn a_28820_requests_that_do_not_fit_the_operation_are_refused() {
    let digest = |len: usize| Base64::encode_string(&vec![0; len]);
    for (body, expected) in [
        (json!({"keyId": "no-such-key", "data": digest(32)}), 5),
        (json!({"keyId": "kek-v1", "data": digest(32)}), 9),
        (json!({"keyId": "sig-p256", "data": digest(48)}), 3),
        (
            json!({"keyId": "sig-p256", "data": digest(32), "algorithm": 99}),
            3,
        ),
        (
            json!({"keyId": "bad label with spaces", "data": digest(32)}),
            3,
        ),
    ] {
        let answer = call(Method::POST, "/v1/sign", Some(body.clone()));
        assert_eq!(code(&answer), expected, "{body}");
    }
    for (key_id, algorithm, expected) in [
        ("kek-v1", json!("SYMMETRIC_ENCRYPTION_UNSPECIFIED"), 3),
        ("kek-v1", json!(7), 3),
        ("sig-p256", json!("AES_256_GCM"), 9),
    ] {
        let body = json!({"keyId": key_id, "plaintext": digest(32), "algorithm": algorithm});
        let answer = call(Method::POST, "/v1/encrypt", Some(body.clone()));
        assert_eq!(code(&answer), expected, "{body}");
    }
    let too_large = json!({
        "keyId": "kek-v1",
        "plaintext": digest(ti_hsm_sidecar::MAX_DATA_LEN + 1),
        "algorithm": "AES_256_GCM",
    });
    assert_eq!(code(&call(Method::POST, "/v1/encrypt", Some(too_large))), 3);
}

/// A_28829 GetCertificate: a key without a certificate on the token is NOT_FOUND, never an
/// empty answer.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn a_28829_get_certificate_of_a_key_without_one_is_not_found() {
    assert_eq!(code(&call(Method::GET, "/v1/certs/sig-p256", None)), 5);
}

/// A_28829 HealthCheck, HP-8: SERVING while a session reaches the token, with the version
/// and the module's description; the probe `ti-hsm-pkcs11-sidecar health` runs reads it over
/// the socket, and a socket nobody serves is an error, not NOT_SERVING.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn a_28829_health_check_reports_the_token_and_the_version() {
    let (status, health) = call(Method::GET, "/v1/health", None);
    assert_eq!(status, 200, "{health}");
    assert_eq!(health["status"], "SERVING");
    assert_eq!(health["version"], env!("CARGO_PKG_VERSION"));
    assert!(
        health["hsmInfo"].as_str().unwrap().contains("PKCS#11"),
        "{health}"
    );
    let (runtime, socket, _) = started();
    assert!(
        runtime
            .block_on(probe(&Target::Unix(socket.clone())))
            .unwrap()
    );
    let absent = std::env::temp_dir().join("ti-hsm-sidecar-no-such.sock");
    assert!(runtime.block_on(probe(&Target::Unix(absent))).is_err());
}

/// servers.md rules 27 and 29: the socket is group-accessible and nothing for others, so a
/// workload under another arbitrary UID with group 0 or the pod's fsGroup connects; a
/// second sidecar on a socket that answers is refused, not swapped in.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn servers_rules_27_29_the_socket_is_for_owner_and_group_and_a_live_one_is_kept() {
    use std::os::unix::fs::PermissionsExt as _;

    let (runtime, socket, module) = started();
    let mode = std::fs::metadata(socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660, "{mode:o}");
    let pool = module
        .pool(
            TOKEN,
            &AuthPin::from(provision::USER_PIN),
            std::num::NonZeroUsize::new(1).unwrap(),
        )
        .unwrap();
    let second = HsmProxy::start(
        Pkcs11Backend::new(pool, Duration::from_secs(1), Iv::Random, String::new()),
        &[],
    )
    .unwrap();
    let refused = runtime
        .block_on(ti_hsm_sidecar::transport::http::serve(
            Arc::new(second),
            ti_hsm_sidecar::transport::Listener::Unix(socket.clone()),
            Duration::from_secs(5),
            |_: &ti_hsm_sidecar::Change| {},
            std::future::pending(),
        ))
        .unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::AddrInUse, "{refused}");
    assert!(
        runtime
            .block_on(probe(&Target::Unix(socket.clone())))
            .unwrap()
    );
}
