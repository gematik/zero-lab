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

//! Keys derived from a seed by the provisioning (TASK-389 #3), served by the sidecar: the
//! same seed gives every token the same keys, another seed other keys.
//!
//! Gated like the token suite (`just hsm-sidecar-softhsm2`); needs the feature `simulator`.

mod support;

use std::num::NonZeroUsize;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use cryptoki::types::AuthPin;
use der::{Decode as _, Encode as _};
use support::pki::{Ca, valid_for};
use ti_hsm_sidecar::provision::{self, Imports, Make};
use ti_hsm_sidecar::{Digest, HsmProxy, Iv, KeyKind, KeySpec, Module, Pkcs11Backend};

fn proxy(module: &Module, token: &str, seed: [u8; 32]) -> HsmProxy {
    proxy_with(module, token, seed, &Imports::default())
}

fn specs() -> [KeySpec; 3] {
    [
        ("sig", KeyKind::EcdsaP256),
        ("sig-384", KeyKind::EcdsaP384),
        ("kek", KeyKind::Aes256Gcm),
    ]
    .map(|(key_id, kind)| KeySpec {
        key_id: key_id.to_owned(),
        kind,
    })
}

/// Initialises a token, one at a time: SoftHSM2 offers one free slot, and two tests that
/// initialise at once take the same one.
fn provision_token(module: &Module, token: &str) {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    provision::token(module, token).expect("the token is provisioned");
}

fn proxy_with(module: &Module, token: &str, seed: [u8; 32], imports: &Imports) -> HsmProxy {
    let pin = AuthPin::from(provision::USER_PIN);
    provision_token(module, token);
    let pool = module
        .pool(token, &pin, NonZeroUsize::new(1).unwrap())
        .unwrap();
    let keys = specs();
    provision::keys_with(
        &module.open(token, &pin).unwrap(),
        &keys,
        Make::Derived(seed),
        imports,
    )
    .expect("the keys are derived onto the token");
    HsmProxy::start(
        Pkcs11Backend::new(pool, Duration::from_secs(5), Iv::Random, String::new()),
        &keys,
    )
    .expect("the derived keys are served")
}

/// TASK-389 #3: two tokens started with one seed hold the same keys: the same public keys on
/// both curves, and what one encrypts the other decrypts; a token started again finds its
/// keys rather than deriving them twice; another seed gives other keys. The derived keys are
/// sensitive and not extractable, so the sidecar serves them.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_3_one_seed_gives_every_token_the_same_keys() {
    let module = module();
    let seed = [42u8; 32];
    let a = proxy(module, "sim-a", seed);
    let b = proxy(module, "sim-b", seed);
    let other = proxy(module, "sim-other", [43u8; 32]);

    for key in ["sig", "sig-384"] {
        assert_eq!(
            a.public_key(key).unwrap(),
            b.public_key(key).unwrap(),
            "{key}"
        );
        assert_ne!(
            a.public_key(key).unwrap(),
            other.public_key(key).unwrap(),
            "{key}"
        );
    }
    let sealed = a
        .encrypt("kek", b"a data-encryption key", b"row 1")
        .unwrap();
    assert_eq!(
        b.decrypt("kek", &sealed, b"row 1").unwrap(),
        b"a data-encryption key"
    );
    assert!(other.decrypt("kek", &sealed, b"row 1").is_err());
    assert_eq!(b.sign("sig", &[7; 32], Digest::None).unwrap().len(), 64);

    let again = proxy(module, "sim-a", seed);
    assert_eq!(
        again.public_key("sig").unwrap(),
        a.public_key("sig").unwrap()
    );
}

/// A fresh directory for the files of one test.
fn directory(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ti-hsm-sidecar-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    dir
}

fn write(dir: &Path, name: &str, content: &str, mode: u32) {
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn der(pem: &str) -> Vec<u8> {
    pem_rfc7468::decode_vec(pem.as_bytes()).unwrap().1
}

/// The module, loaded once for the process: a module is initialised once, and kept to the end
/// of the process, as the sidecar keeps it.
fn module() -> &'static Module {
    static MODULE: OnceLock<Module> = OnceLock::new();
    MODULE.get_or_init(|| {
        let path = std::env::var_os("TI_HSM_PKCS11_MODULE_PATH")
            .map(PathBuf::from)
            .expect(
                "TI_HSM_PKCS11_MODULE_PATH: the PKCS#11 module to drive (just hsm-sidecar-softhsm2)",
            );
        Module::load(&path).expect("the module loads")
    })
}

/// TASK-389 #1, A_28829: a key and its certificate from files are on the token, so a client
/// that asks for a key's certificate, as the Java provider does, gets the imported one, and
/// the key signs; a token started again keeps them.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_1_an_imported_key_and_its_certificate_are_served() {
    let module = module();
    let issued = Ca::new("import").issue("sig", vec![], valid_for(1));
    let dir = directory("import");
    write(&dir, "sig.key.pem", &issued.key, 0o600);
    write(&dir, "sig.crt.pem", &issued.cert, 0o644);
    write(&dir, "..data", "", 0o644);
    let (imports, warnings) = Imports::read(&dir, &specs()).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");

    let proxy = proxy_with(module, "sim-import", [42u8; 32], &imports);
    let served = proxy.certificate("sig").unwrap();
    assert_eq!(der(&served.pem), der(&issued.cert));
    let cert = x509_cert::Certificate::from_der(&der(&issued.cert)).unwrap();
    assert_eq!(
        proxy.public_key("sig").unwrap().der,
        cert.tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap()
    );
    assert_eq!(proxy.sign("sig", &[7; 32], Digest::None).unwrap().len(), 64);

    let again = proxy_with(module, "sim-import", [42u8; 32], &imports);
    assert_eq!(
        der(&again.certificate("sig").unwrap().pem),
        der(&issued.cert)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// TASK-389 #1: a certificate alone is put beside the key derived from the seed when it
/// certifies that key, and refused when it certifies another.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_1_a_certificate_alone_certifies_the_derived_key_or_is_refused() {
    let module = module();
    let ca = Ca::new("derived");
    let derived = proxy(module, "sim-cert", [44u8; 32])
        .public_key("sig")
        .unwrap()
        .der;
    let dir = directory("cert");
    let cert = ca.issue_for("sig", &derived);
    write(&dir, "sig.crt.pem", &cert, 0o644);
    let (imports, _) = Imports::read(&dir, &specs()).unwrap();
    let proxy = proxy_with(module, "sim-cert", [44u8; 32], &imports);
    assert_eq!(der(&proxy.certificate("sig").unwrap().pem), der(&cert));

    let other = directory("cert-other");
    write(
        &other,
        "sig.crt.pem",
        &ca.issue("sig", vec![], valid_for(1)).cert,
        0o644,
    );
    let (imports, _) = Imports::read(&other, &specs()).unwrap();
    let pin = AuthPin::from(provision::USER_PIN);
    provision_token(module, "sim-cert-other");
    let refused = provision::keys_with(
        &module.open("sim-cert-other", &pin).unwrap(),
        &specs(),
        Make::Derived([44u8; 32]),
        &imports,
    )
    .unwrap_err();
    assert!(refused.to_string().contains("for another key"), "{refused}");
    for dir in [dir, other] {
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// TASK-389 #1, servers.md rule 27: what a directory of imports may not hold is refused before
/// the token is touched, each naming its file: a name of neither kind, a key the keys file
/// does not list or that does not sign, a key on another curve, a certificate for another key
/// than the key file's, a key file group or others can write; one others can read is a
/// warning.
#[test]
fn task_389_1_a_directory_of_imports_is_checked_before_the_token() {
    let ca = Ca::new("refusals");
    let (a, b) = (
        ca.issue("a", vec![], valid_for(1)),
        ca.issue("b", vec![], valid_for(1)),
    );
    let refused = |files: &[(&str, &str, u32)]| {
        let dir = directory("refused");
        for (name, content, mode) in files {
            write(&dir, name, content, *mode);
        }
        let result = Imports::read(&dir, &specs()).map(|(_, warnings)| warnings);
        let _ = std::fs::remove_dir_all(&dir);
        result
    };
    for (files, says) in [
        (vec![("sig.pem", a.key.as_str(), 0o600)], "neither"),
        (
            vec![("unknown.key.pem", a.key.as_str(), 0o600)],
            "no key unknown",
        ),
        (
            vec![("kek.key.pem", a.key.as_str(), 0o600)],
            "not a signing key",
        ),
        (
            vec![("sig-384.key.pem", a.key.as_str(), 0o600)],
            "not a PKCS#8 key",
        ),
        (
            vec![("sig.key.pem", a.cert.as_str(), 0o600)],
            "PEM block PRIVATE KEY",
        ),
        (
            vec![
                ("sig.key.pem", a.key.as_str(), 0o600),
                ("sig.crt.pem", b.cert.as_str(), 0o644),
            ],
            "not for the key",
        ),
        (vec![("sig.key.pem", a.key.as_str(), 0o620)], "rule 27"),
    ] {
        let error = refused(&files).unwrap_err();
        assert!(error.contains(says), "{says}: {error}");
        assert!(!error.contains("BEGIN"), "{error}");
    }
    let warnings = refused(&[("sig.key.pem", a.key.as_str(), 0o644)]).unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
}
