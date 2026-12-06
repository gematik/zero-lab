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

//! The sidecar's interface in its HTTP mapping end to end on the gRPC backend: JSON over the
//! Unix socket, the keys held by an elder HSM proxy, gematik's `hsm_sim` as it is published
//! (TASK-512 #3).
//!
//! Gated: `just hsm-sidecar-hsm-sim` starts `hsm_sim` over plaintext, TLS and mTLS, and sets
//! `HSM_SIDECAR_TEST_UPSTREAM_*`. `hsm_sim` derives every key from its `key_id`, the curve
//! from its suffix; the keys file maps the sidecar's `key_id`s to those labels.

#![cfg(feature = "grpc")]

mod support;

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use base64ct::{Base64, Encoding as _};
use der::{Decode as _, Encode as _};
use ecdsa::signature::hazmat::PrehashVerifier as _;
use hyper::Method;
use serde_json::{Value, json};
use sha2::Digest as _;
use support::http::{bytes, code};
use ti_hsm_sidecar::{GrpcBackend, HsmProxy, KeySet, Upstream};
use tokio::net::UnixStream;

const KEYS: &str = r#"{"keys": [
    {"key_id": "sig-p256", "label": "zero-lab-sig.p256", "kind": "ecdsa-p256"},
    {"key_id": "sig-p384", "label": "zero-lab-sig.p384", "kind": "ecdsa-p384"},
    {"key_id": "kek-v1", "label": "zero-lab-kek", "kind": "aes-256-gcm"}]}"#;

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name}: just hsm-sidecar-hsm-sim"))
}

fn file(name: &str) -> Vec<u8> {
    let path = var(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{name} {path}: {e}"))
}

fn authority(name: &str) -> String {
    let url = var(name);
    match url.split_once("://") {
        Some((_, authority)) => authority.to_owned(),
        None => panic!("{name}: a URL, not {url}"),
    }
}

fn plaintext() -> Upstream {
    Upstream::Plaintext {
        authority: authority("HSM_SIDECAR_TEST_UPSTREAM_PLAINTEXT"),
    }
}

fn connect(upstream: &Upstream) -> Result<GrpcBackend, ti_hsm_sidecar::BackendError> {
    GrpcBackend::connect(upstream, Duration::from_secs(10), SystemTime::now())
}

/// A runtime, and the sidecar on the plaintext upstream on its socket in it; started once.
fn started() -> &'static (tokio::runtime::Runtime, PathBuf) {
    static STARTED: OnceLock<(tokio::runtime::Runtime, PathBuf)> = OnceLock::new();
    STARTED.get_or_init(|| {
        let backend = connect(&plaintext()).expect("hsm_sim answers");
        let proxy = HsmProxy::start_with(backend, KeySet::parse(KEYS).unwrap())
            .expect("hsm_sim has the signing keys");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let socket =
            std::env::temp_dir().join(format!("ti-hsm-proxy-sidecar-{}.sock", std::process::id()));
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
        (runtime, socket)
    })
}

/// One request to the sidecar.
fn call(method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
    let (runtime, socket) = started();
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
    spki::SubjectPublicKeyInfoOwned::from_der(&bytes(&key["publicKeyDer"]))
        .unwrap()
        .subject_public_key
        .raw_bytes()
        .to_vec()
}

/// A_28829 Sign, TASK-512 #3: the elder signs the digest the sidecar hashed and fitted, and
/// the signature, r and s of the curve's length, verifies with another implementation against
/// the key GetPublicKey returns.
#[test]
#[ignore = "needs hsm_sim: just hsm-sidecar-hsm-sim"]
fn a_28829_sign_on_the_elder_verifies_against_get_public_key() {
    let message = b"signed through the elder HSM proxy";
    for (key_id, algorithm, data, digest) in [
        (
            "sig-p256",
            "NONE",
            sha2::Sha256::digest(message).to_vec(),
            sha2::Sha256::digest(message).to_vec(),
        ),
        (
            "sig-p256",
            "SHA512",
            message.to_vec(),
            sha2::Sha512::digest(message)[..32].to_vec(),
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
        let point = point(key_id);
        let verified = if key_id == "sig-p256" {
            let key = ecdsa::VerifyingKey::<p256::NistP256>::from_sec1_bytes(&point).unwrap();
            let signature = ecdsa::Signature::<p256::NistP256>::from_slice(&signature).unwrap();
            key.verify_prehash(&digest, &signature).is_ok()
        } else {
            let key = ecdsa::VerifyingKey::<p384::NistP384>::from_sec1_bytes(&point).unwrap();
            let signature = ecdsa::Signature::<p384::NistP384>::from_slice(&signature).unwrap();
            key.verify_prehash(&digest, &signature).is_ok()
        };
        assert!(verified, "{key_id} {algorithm}");
    }
}

/// A_28829 Encrypt and Decrypt, TASK-512 #1: what the elder encrypted decrypts with the same
/// associated data, and other associated data is refused with the elder's code as the
/// profile's error, and no plaintext.
#[test]
#[ignore = "needs hsm_sim: just hsm-sidecar-hsm-sim"]
fn a_28829_encrypt_and_decrypt_on_the_elder_authenticate_the_associated_data() {
    let aad = Base64::encode_string(b"row 7");
    let (status, sealed) = call(
        Method::POST,
        "/v1/encrypt",
        Some(
            json!({"keyId": "kek-v1", "plaintext": Base64::encode_string(b"a data key"),
            "algorithm": "AES_256_GCM", "associatedData": aad}),
        ),
    );
    assert_eq!(status, 200, "{sealed}");
    assert_eq!(bytes(&sealed["iv"]).len(), 12);
    assert_eq!(bytes(&sealed["tag"]).len(), 16);
    let mut opened = sealed.clone();
    opened["keyId"] = json!("kek-v1");
    opened["algorithm"] = json!("AES_256_GCM");
    opened["associatedData"] = json!(aad);
    let (status, plain) = call(Method::POST, "/v1/decrypt", Some(opened.clone()));
    assert_eq!(status, 200, "{plain}");
    assert_eq!(bytes(&plain["plaintext"]), b"a data key");
    opened["associatedData"] = json!(Base64::encode_string(b"row 8"));
    let refused = call(Method::POST, "/v1/decrypt", Some(opened));
    // hsm_sim answers a tag that does not authenticate with INTERNAL, not INVALID_ARGUMENT;
    // the sidecar passes the elder's code on rather than guess what an INTERNAL meant.
    assert!(
        [3, 13].contains(&code(&refused)) && refused.1.get("plaintext").is_none(),
        "{}",
        refused.1
    );
}

/// A_28829 GetCertificate: the elder's certificate is given out once it certifies the key
/// that signs.
#[test]
#[ignore = "needs hsm_sim: just hsm-sidecar-hsm-sim"]
fn a_28829_get_certificate_from_the_elder_certifies_the_key() {
    let (status, answer) = call(Method::GET, "/v1/certs/sig-p256", None);
    assert_eq!(status, 200, "{answer}");
    let (_, der) =
        pem_rfc7468::decode_vec(answer["certificatePem"].as_str().unwrap().as_bytes()).unwrap();
    let certificate = x509_cert::Certificate::from_der(&der).unwrap();
    assert_eq!(
        certificate
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes(),
        point("sig-p256").as_slice()
    );
    assert!(certificate.to_der().is_ok());
}

/// A_28829 HealthCheck, TASK-512: the sidecar serves while the elder does and says which one
/// it calls; a key the keys file does not name is not found, whatever the elder would derive.
#[test]
#[ignore = "needs hsm_sim: just hsm-sidecar-hsm-sim"]
fn a_28829_health_names_the_elder_and_only_the_keys_file_is_served() {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let health = loop {
        let (status, health) = call(Method::GET, "/v1/health", None);
        assert_eq!(status, 200, "{health}");
        if health["status"] == "SERVING" || std::time::Instant::now() > deadline {
            break health;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(health["status"], "SERVING", "{health}");
    assert!(
        health["hsmInfo"]
            .as_str()
            .unwrap()
            .contains("HSM proxy at http://"),
        "{health}"
    );
    let unknown = call(Method::GET, "/v1/keys/other.p256", None);
    assert_eq!(code(&unknown), 5, "{}", unknown.1);
}

/// servers.md rule 29, TASK-512 #1: the elder is reached over TLS verified against its CA,
/// and over mTLS with the sidecar's certificate; a CA that did not issue its certificate, and
/// mTLS without the sidecar's certificate, are refused before any key is used.
#[test]
#[ignore = "needs hsm_sim: just hsm-sidecar-hsm-sim"]
fn task_512_1_the_elder_over_tls_and_mtls() {
    let ca = file("HSM_SIDECAR_TEST_UPSTREAM_CA_PATH");
    let client = (
        file("HSM_SIDECAR_TEST_UPSTREAM_CERT_PATH"),
        file("HSM_SIDECAR_TEST_UPSTREAM_KEY_PATH"),
    );
    let tls = Upstream::Tls {
        authority: authority("HSM_SIDECAR_TEST_UPSTREAM_TLS"),
        ca: ca.clone(),
        client: None,
    };
    let mtls = Upstream::Tls {
        authority: authority("HSM_SIDECAR_TEST_UPSTREAM_MTLS"),
        ca: ca.clone(),
        client: Some(client),
    };
    for upstream in [&tls, &mtls] {
        let backend = connect(upstream).unwrap_or_else(|e| panic!("{upstream:?}: {e}"));
        let proxy = HsmProxy::start_with(backend, KeySet::parse(KEYS).unwrap()).unwrap();
        let signature = proxy
            .sign("sig-p256", b"over TLS", ti_hsm_sidecar::Digest::Sha256)
            .unwrap();
        assert_eq!(signature.len(), 64);
    }
    let Upstream::Tls { authority, .. } = &mtls else {
        unreachable!()
    };
    let without = Upstream::Tls {
        authority: authority.clone(),
        ca,
        client: None,
    };
    assert!(
        connect(&without).is_err(),
        "mTLS without a client certificate"
    );
    let other = support::pki::Ca::new("not the elder's CA");
    let Upstream::Tls { authority, .. } = &tls else {
        unreachable!()
    };
    let wrong = Upstream::Tls {
        authority: authority.clone(),
        ca: other.cert.into_bytes(),
        client: None,
    };
    assert!(connect(&wrong).is_err(), "a CA that did not issue it");
}
