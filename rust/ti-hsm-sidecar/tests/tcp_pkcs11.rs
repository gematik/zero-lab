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

//! The TCP listener inside the cluster against the sidecar on a software token (servers.md
//! rule 29): the sidecar's own mTLS with an allowlist, and plaintext the operator has
//! accepted, each probed by `ti-hsm-pkcs11-sidecar health` on the listener itself.
//!
//! Gated like the token suite (`just hsm-sidecar-softhsm2`). The CA and the certificates are
//! made by the test, keys included.

#![cfg(feature = "http")]

mod support;

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use cryptoki::types::AuthPin;
use hyper::Method;
use serde_json::{Value, json};
use support::http::{bytes, client, code, json as call, tls};
use support::pki::{Ca, dns, expired, loopback, uri, valid_for};
use ti_hsm_sidecar::provision::{self, Make};
use ti_hsm_sidecar::transport::Listener;
use ti_hsm_sidecar::transport::http::{self, Target, probe};
use ti_hsm_sidecar::transport::tls::{Clients, TlsListener, pinned_client};
use ti_hsm_sidecar::{HsmProxy, Iv, KeyKind, KeySet, KeySpec, Module, Pkcs11Backend};

const TOKEN: &str = "ti-hsm-sidecar-tcp";

fn module() -> &'static Module {
    static MODULE: OnceLock<Module> = OnceLock::new();
    MODULE.get_or_init(|| {
        let path = std::env::var_os("TI_HSM_PKCS11_MODULE_PATH")
            .map(PathBuf::from)
            .expect(
                "TI_HSM_PKCS11_MODULE_PATH: the PKCS#11 module to drive (just hsm-sidecar-softhsm2)",
            );
        let module = Module::load(&path).expect("the module loads");
        provision::token(&module, TOKEN).expect("the token is provisioned");
        // The key is made once, here: the tests start their sidecars in parallel, and two
        // that each made a missing key would leave two keys under one label.
        module
            .open(TOKEN, &AuthPin::from(provision::USER_PIN))
            .and_then(|token| provision::keys(&token, &keys(), Make::Random))
            .expect("the signing key is on the token");
        module
    })
}

fn proxy(keys: KeySet) -> Arc<HsmProxy> {
    let pool = module()
        .pool(
            TOKEN,
            &AuthPin::from(provision::USER_PIN),
            NonZeroUsize::new(2).unwrap(),
        )
        .unwrap();
    let backend = Pkcs11Backend::new(pool, Duration::from_secs(5), Iv::Random, String::new());
    Arc::new(HsmProxy::start_with(backend, keys).unwrap())
}

fn keys() -> [KeySpec; 1] {
    [KeySpec {
        label: "sig".to_owned(),
        kind: KeyKind::EcdsaP256,
    }]
}

/// Starts the sidecar on a free port of 127.0.0.1 and returns the port once it accepts
/// connections. A port is free when it is picked, but another process may take it before the
/// sidecar binds it; then the sidecar is started again on another one.
fn start(
    runtime: &tokio::runtime::Runtime,
    listener: impl Fn(SocketAddr) -> Listener,
) -> SocketAddr {
    start_with(runtime, &KeySet::of(&keys()).unwrap(), listener)
}

/// As [`start`], serving the keys of `keys`.
fn start_with(
    runtime: &tokio::runtime::Runtime,
    keys: &KeySet,
    listener: impl Fn(SocketAddr) -> Listener,
) -> SocketAddr {
    for _ in 0..5 {
        let address = free_address();
        let server = runtime.spawn(http::serve(
            proxy(keys.clone()),
            listener(address),
            Duration::from_secs(5),
            |_: &ti_hsm_sidecar::Change| {},
            std::future::pending(),
        ));
        for _ in 0..100 {
            if std::net::TcpStream::connect(address).is_ok() {
                return address;
            }
            if server.is_finished() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        server.abort();
    }
    panic!("the sidecar did not come up on any of five ports");
}

fn free_address() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn sign() -> Value {
    json!({"keyId": "sig", "data": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="})
}

/// servers.md rule 29, HP-9: over its own mTLS the sidecar answers the interface only to a
/// client whose certificate names an identity of the allowlist; one of another identity and
/// one without a certificate are UNAUTHENTICATED, one with an expired certificate does not
/// get through the handshake. `/v1/health` answers without a client certificate, as a probe
/// has none (rule 31), and `ti-hsm-pkcs11-sidecar health` reads it over TLS pinned to the
/// sidecar's own certificate.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn servers_rule_29_mtls_admits_the_allowlist_and_nobody_else() {
    let ca = Ca::new("ti-hsm-pkcs11-sidecar CA");
    let server = ca.issue(
        "ti-hsm-pkcs11-sidecar",
        vec![dns("localhost"), loopback()],
        valid_for(1),
    );
    let pep = ca.issue("pep", vec![uri("spiffe://zeta/pep")], valid_for(1));
    let stranger = ca.issue(
        "stranger",
        vec![uri("spiffe://zeta/stranger")],
        valid_for(1),
    );
    let old = ca.issue("pep", vec![uri("spiffe://zeta/pep")], expired());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let address = start(&runtime, |address| Listener::Tls {
        address,
        tls: TlsListener::new(
            server.cert.as_bytes(),
            server.key.as_bytes(),
            Some(Clients {
                ca: ca.cert.as_bytes(),
                allow: vec!["spiffe://zeta/pep".to_owned()],
            }),
            SystemTime::now(),
        )
        .unwrap(),
    });
    runtime.block_on(async {
        let admitted = tls(address, &client(&ca.cert, Some(&pep))).await.unwrap();
        let (status, signed) = call(admitted, Method::POST, "/v1/sign", Some(sign())).await;
        assert_eq!(status, 200, "{signed}");
        assert_eq!(bytes(&signed["signature"]).len(), 64);

        let other = tls(address, &client(&ca.cert, Some(&stranger)))
            .await
            .unwrap();
        assert_eq!(
            code(&call(other, Method::POST, "/v1/sign", Some(sign())).await),
            16
        );

        let anonymous = client(&ca.cert, None);
        let refused = call(
            tls(address, &anonymous).await.unwrap(),
            Method::POST,
            "/v1/sign",
            Some(sign()),
        )
        .await;
        assert_eq!(code(&refused), 16);
        let refused = call(
            tls(address, &anonymous).await.unwrap(),
            Method::GET,
            "/v1/keys/sig",
            None,
        )
        .await;
        assert_eq!(code(&refused), 16);
        let (status, health) = call(
            tls(address, &anonymous).await.unwrap(),
            Method::GET,
            "/v1/health",
            None,
        )
        .await;
        assert_eq!((status, &health["status"]), (200, &json!("SERVING")));

        let refused = match tls(address, &client(&ca.cert, Some(&old))).await {
            Err(_) => true,
            Ok(stream) => {
                ti_hsm_sidecar::transport::http::call(stream, Method::POST, "/v1/sign", None)
                    .await
                    .is_err()
            }
        };
        assert!(refused, "an expired client certificate was taken");

        let pinned = Arc::new(pinned_client(server.cert.as_bytes()).unwrap());
        assert!(probe(&Target::Tls(address, pinned)).await.unwrap());
        // The probe's TLS accepts the sidecar's certificate and no other of the CA.
        let foreign = Arc::new(pinned_client(pep.cert.as_bytes()).unwrap());
        assert!(probe(&Target::Tls(address, foreign)).await.is_err());
    });
}

/// A_28830, HP-9: over mTLS a key can be restricted to named callers. Both clients are on
/// the listener's allowlist; the one the keys file names for the key signs with it, the
/// other is refused with PERMISSION_DENIED.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn a_28830_a_key_restricted_to_its_callers_refuses_another_with_permission_denied() {
    let ca = Ca::new("ti-hsm-pkcs11-sidecar CA");
    let server = ca.issue(
        "ti-hsm-pkcs11-sidecar",
        vec![dns("localhost"), loopback()],
        valid_for(1),
    );
    let pep = ca.issue("pep", vec![uri("spiffe://zeta/pep")], valid_for(1));
    let pdp = ca.issue("pdp", vec![uri("spiffe://zeta/pdp")], valid_for(1));
    let keys = KeySet::parse(
        r#"{"keys": [{"key_id": "sig", "kind": "ecdsa-p256", "callers": ["spiffe://zeta/pep"]}]}"#,
    )
    .unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let address = start_with(&runtime, &keys, |address| Listener::Tls {
        address,
        tls: TlsListener::new(
            server.cert.as_bytes(),
            server.key.as_bytes(),
            Some(Clients {
                ca: ca.cert.as_bytes(),
                allow: vec![
                    "spiffe://zeta/pep".to_owned(),
                    "spiffe://zeta/pdp".to_owned(),
                ],
            }),
            SystemTime::now(),
        )
        .unwrap(),
    });
    runtime.block_on(async {
        let named = tls(address, &client(&ca.cert, Some(&pep))).await.unwrap();
        let (status, signed) = call(named, Method::POST, "/v1/sign", Some(sign())).await;
        assert_eq!(status, 200, "{signed}");
        assert_eq!(bytes(&signed["signature"]).len(), 64);

        let other = tls(address, &client(&ca.cert, Some(&pdp))).await.unwrap();
        let refused = call(other, Method::POST, "/v1/sign", Some(sign())).await;
        assert_eq!(code(&refused), 7);
        assert!(
            refused.1["message"].as_str().unwrap().contains("sig"),
            "{}",
            refused.1
        );
        let other = tls(address, &client(&ca.cert, Some(&pdp))).await.unwrap();
        assert_eq!(
            code(&call(other, Method::GET, "/v1/keys/sig", None).await),
            7
        );
    });

    // A listener without client certificates cannot hold a restriction and is not built.
    let tls_only = TlsListener::new(
        server.cert.as_bytes(),
        server.key.as_bytes(),
        None,
        SystemTime::now(),
    )
    .unwrap();
    assert!(tls_only.check_callers(keys.callers()).is_err());
}

/// servers.md rule 29: plaintext inside the cluster, accepted by the operator: the interface
/// answers over HTTP/1.1 without TLS, the caller is the deployment's to check, and
/// `ti-hsm-pkcs11-sidecar health` reads `/v1/health` on the listener.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn servers_rule_29_plaintext_in_the_cluster_once_the_operator_accepts_it() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let address = start(&runtime, |address| Listener::Plaintext { address });
    runtime.block_on(async {
        let plain = tokio::net::TcpStream::connect(address).await.unwrap();
        let (status, signed) = call(plain, Method::POST, "/v1/sign", Some(sign())).await;
        assert_eq!(status, 200, "{signed}");
        assert_eq!(bytes(&signed["signature"]).len(), 64);
        assert!(probe(&Target::Plaintext(address)).await.unwrap());
    });
}
