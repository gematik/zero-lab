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

//! The conformance suite of the PKCS#11 adapter (TASK-389): what the sidecar needs of a token,
//! and what the token did, as assertions. `docs/softhsm2.md` reads them out for SoftHSM2.
//!
//! Gated: `TI_HSM_PKCS11_MODULE_PATH` names the module, and for SoftHSM2 `SOFTHSM2_CONF` a
//! configuration whose token directory may be written. `just hsm-sidecar-softhsm2` sets both,
//! with a fresh token directory, and runs the suite; it needs the `conformance` feature for
//! the probes that ask the token to do what it must refuse. The token is provisioned by the
//! suite with TEST-ONLY PINs; no key leaves it.

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use cryptoki::error::RvError;
use cryptoki::mechanism::MechanismType;
use cryptoki::types::AuthPin;
use ecdsa::signature::hazmat::PrehashVerifier as _;
use sha2::Digest as _;
use ti_hsm_sidecar::{Curve, Error, Iv, KeyFacts, Module, SigningKey, Token};

const TOKEN: &str = "ti-hsm-sidecar-token";

fn user_pin() -> AuthPin {
    AuthPin::from(ti_hsm_sidecar::provision::USER_PIN)
}

fn module() -> &'static Module {
    static MODULE: OnceLock<Module> = OnceLock::new();
    MODULE.get_or_init(|| {
        let path = std::env::var_os("TI_HSM_PKCS11_MODULE_PATH")
            .map(PathBuf::from)
            .expect(
                "TI_HSM_PKCS11_MODULE_PATH: the PKCS#11 module to drive (just hsm-sidecar-softhsm2)",
            );
        let module = Module::load(&path).expect("the module loads");
        ti_hsm_sidecar::provision::token(&module, TOKEN).expect("the token is provisioned");
        module
    })
}

fn token() -> Token {
    module()
        .open(TOKEN, &user_pin())
        .expect("a session on the token")
}

fn return_code<T: std::fmt::Debug>(result: Result<T, Error>) -> Option<RvError> {
    result.expect_err("the token refused").return_code()
}

fn not_authentic<T: std::fmt::Debug>(result: Result<T, Error>) -> bool {
    let refused = result.expect_err("the token refused");
    eprintln!("not authentic: {refused}");
    refused.not_authentic()
}

/// Verifies `signature` (r and s) of `key` over `digest` with an implementation that is
/// not the token's.
fn verifies(token: &Token, key: &SigningKey, digest: &[u8], signature: &[u8]) -> bool {
    let point = token.public_point(key).expect("the public point");
    match key.curve() {
        Curve::P256 => {
            let key = ecdsa::VerifyingKey::<p256::NistP256>::from_sec1_bytes(&point).unwrap();
            let sig = ecdsa::Signature::<p256::NistP256>::from_slice(signature).unwrap();
            key.verify_prehash(digest, &sig).is_ok()
        }
        Curve::P384 => {
            let key = ecdsa::VerifyingKey::<p384::NistP384>::from_sec1_bytes(&point).unwrap();
            let sig = ecdsa::Signature::<p384::NistP384>::from_slice(signature).unwrap();
            key.verify_prehash(digest, &sig).is_ok()
        }
        Curve::BrainpoolP256r1 => {
            let key =
                ecdsa::VerifyingKey::<bp256::BrainpoolP256r1>::from_sec1_bytes(&point).unwrap();
            let sig = ecdsa::Signature::<bp256::BrainpoolP256r1>::from_slice(signature).unwrap();
            key.verify_prehash(digest, &sig).is_ok()
        }
        _ => unreachable!("a curve the suite does not make"),
    }
}

fn sha256(message: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(message).to_vec()
}

fn sha384(message: &[u8]) -> Vec<u8> {
    sha2::Sha384::digest(message).to_vec()
}

/// TASK-389 #7, TASK-477: the token lists every mechanism the sidecar asks for, ECDSA over
/// a digest and AES-GCM, and those the suite provisions its keys with.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_7_the_token_lists_the_mechanisms_the_interface_needs() {
    let token = token();
    for mechanism in [
        MechanismType::ECC_KEY_PAIR_GEN,
        MechanismType::AES_KEY_GEN,
        MechanismType::ECDSA,
        MechanismType::AES_GCM,
    ] {
        assert!(token.has_mechanism(mechanism).unwrap(), "{mechanism}");
    }
    assert!(module().describe().unwrap().contains("PKCS#11"));
}

/// TASK-389 #4: a signing key is made on the token sensitive and not extractable, and has
/// been so from the start; it signs and does nothing else, and the token refuses another
/// use as one the key does not have.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_4_a_signing_key_stays_on_the_token_and_only_signs() {
    let token = token();
    for curve in [Curve::P256, Curve::P384] {
        let key = token
            .signing_key(&format!("only-signs-{curve:?}"), curve)
            .unwrap();
        // PKCS#11 defines CKA_ENCRYPT and CKA_WRAP for public and secret keys, not for a
        // private key: SoftHSM2 does not report them, Utimaco CryptoServer reports them true.
        // What a private key may do is what the token refuses below.
        let facts = KeyFacts {
            encrypt: None,
            wrap: None,
            ..token.signing_key_facts(&key).unwrap()
        };
        assert_eq!(
            facts,
            KeyFacts {
                sensitive: Some(true),
                always_sensitive: Some(true),
                extractable: Some(false),
                never_extractable: Some(true),
                sign: Some(true),
                encrypt: None,
                decrypt: Some(false),
                wrap: None,
                unwrap: Some(false),
                derive: Some(false),
            },
            "{curve:?}"
        );
        // Refused as a use the key does not have: SoftHSM2 says CKR_KEY_FUNCTION_NOT_PERMITTED,
        // Utimaco CryptoServer CKR_MECHANISM_INVALID, since AES-GCM is no mechanism of an EC key.
        let refused = return_code(token.misuse_signing_key(&key));
        eprintln!("a signing key asked to encrypt: {refused:?}");
        assert!(
            matches!(
                refused,
                Some(
                    RvError::KeyFunctionNotPermitted
                        | RvError::MechanismInvalid
                        | RvError::KeyTypeInconsistent
                )
            ),
            "{curve:?}: {refused:?}"
        );
    }
}

/// TASK-389 #4: a key-encryption key is made sensitive and not extractable; it encrypts and
/// decrypts and does nothing else. Its value is not given out, and signing with it is
/// refused with CKR_KEY_FUNCTION_NOT_PERMITTED.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_4_a_key_encryption_key_stays_on_the_token_and_only_encrypts_and_decrypts() {
    let token = token();
    let key = token.key_encryption_key("only-encrypts").unwrap();
    assert_eq!(
        token.key_encryption_key_facts(&key).unwrap(),
        KeyFacts {
            sensitive: Some(true),
            always_sensitive: Some(true),
            extractable: Some(false),
            never_extractable: Some(true),
            sign: Some(false),
            encrypt: Some(true),
            decrypt: Some(true),
            wrap: Some(false),
            unwrap: Some(false),
            derive: Some(false),
        }
    );
    // The token answers CKR_ATTRIBUTE_SENSITIVE; cryptoki reports the attribute as absent.
    let refused = token.read_secret_value(&key).unwrap_err();
    assert!(
        refused.to_string().contains("does not report Value"),
        "{refused}"
    );
    assert_eq!(
        return_code(token.misuse_key_encryption_key(&key)),
        Some(RvError::KeyFunctionNotPermitted)
    );
}

/// TASK-389 #5: a signature over a digest the caller made (CKM_ECDSA) is r and s of the
/// curve's length and verifies with another implementation. A digest of another length
/// than the curve's is refused before the token sees it.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_5_a_signature_over_a_digest_verifies_with_another_implementation() {
    let token = token();
    for (curve, hash) in [
        (Curve::P256, sha256 as fn(&[u8]) -> Vec<u8>),
        (Curve::P384, sha384),
    ] {
        let key = token
            .signing_key(&format!("digest-{curve:?}"), curve)
            .unwrap();
        let digest = hash(b"what the TLS handshake signs");
        let signature = token.sign(&key, &digest).unwrap();
        assert_eq!(signature.len(), 2 * curve.field_len(), "{curve:?}");
        assert!(verifies(&token, &key, &digest, &signature), "{curve:?}");
        let other = digest[..digest.len() - 1].to_vec();
        assert!(
            matches!(token.sign(&key, &other), Err(Error::Input(_))),
            "{curve:?}"
        );
    }
}

/// TASK-477: a hash shorter than the curve, with zeros in front as the sidecar fits it,
/// is signed by the token so that the signature verifies over the hash itself: SHA-256 on
/// P-384, which the interface allows.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_477_a_shorter_hash_fitted_with_zeros_verifies_over_the_hash() {
    let token = token();
    let key = token.signing_key("fitted-P384", Curve::P384).unwrap();
    let hash = sha256(b"a JWT's signing input");
    let mut fitted = vec![0; 16];
    fitted.extend_from_slice(&hash);
    let signature = token.sign(&key, &fitted).unwrap();
    assert!(verifies(&token, &key, &hash, &signature));
}

/// TASK-389 #5: brainpoolP256r1, which the TI uses and the interface does not name, is a
/// curve this token makes keys on and signs with; the signature verifies with another
/// implementation.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_5_brainpool_p256r1_is_a_curve_this_token_signs_on() {
    let token = token();
    let key = token
        .signing_key("brainpool", Curve::BrainpoolP256r1)
        .unwrap();
    let digest = sha256(b"an IDP challenge");
    let signature = token.sign(&key, &digest).unwrap();
    assert!(verifies(&token, &key, &digest, &signature));
}

/// TASK-389 #5: AES-256-GCM encrypts and decrypts with and without associated data and for
/// an empty plaintext; the tag is 16 bytes and the IV 12. Another associated data, a
/// changed tag or a changed ciphertext is refused as not authentic, with the code the token
/// uses for it ([`Error::not_authentic`]).
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_5_aes_gcm_authenticates_the_associated_data() {
    let token = token();
    let key = token.key_encryption_key("gcm").unwrap();
    for (plaintext, aad) in [
        (&b"a 32-byte data encryption key..."[..], &b"row 17"[..]),
        (b"no associated data", b""),
        (b"", b"only associated data"),
    ] {
        let sealed = token.encrypt(&key, plaintext, aad, Iv::Random).unwrap();
        assert_eq!((sealed.iv.len(), sealed.tag.len()), (12, 16));
        assert_eq!(sealed.ciphertext.len(), plaintext.len());
        assert_eq!(token.decrypt(&key, &sealed, aad).unwrap(), plaintext);

        // Each refusal on a session of its own: a failed decryption may leave the session
        // unsettled (Token::unsettled), which the pool, not this suite, repairs.
        assert!(not_authentic(
            self::token().decrypt(&key, &sealed, b"row 18")
        ));
        let mut tag = sealed.clone();
        tag.tag[0] ^= 1;
        assert!(not_authentic(self::token().decrypt(&key, &tag, aad)));
        if !plaintext.is_empty() {
            let mut ciphertext = sealed.clone();
            ciphertext.ciphertext[0] ^= 1;
            assert!(not_authentic(self::token().decrypt(&key, &ciphertext, aad)));
        }
    }
}

/// TASK-389 #5: who makes the IV. Two random IVs differ; a given IV gives the same output
/// twice, which a test that compares output needs. Asked to make the IV, a token either
/// makes one that decrypts, or, as SoftHSM2 and Utimaco CryptoServer do, encrypts under
/// the all-zero buffer it was given and leaves it as it was; the adapter then refuses the
/// result rather than hand out a ciphertext under a fixed IV. The line printed says which.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_5_who_makes_the_gcm_iv_and_a_fixed_iv_is_refused() {
    let token = token();
    let key = token.key_encryption_key("iv").unwrap();
    let (one, two) = (
        token.encrypt(&key, b"x", b"", Iv::Random).unwrap(),
        token.encrypt(&key, b"x", b"", Iv::Random).unwrap(),
    );
    assert_ne!(one.iv, two.iv);
    let given = Iv::Given([7; 12]);
    assert_eq!(
        token.encrypt(&key, b"x", b"", given).unwrap(),
        token.encrypt(&key, b"x", b"", given).unwrap()
    );

    let throwaway = token.key_encryption_key("iv-from-token").unwrap();
    match token.encrypt(&throwaway, b"x", b"", Iv::FromToken) {
        Ok(sealed) => {
            eprintln!("the token makes the GCM IV: HSM_SIDECAR_GCM_IV=token");
            assert_ne!(sealed.iv, [0; 12]);
            assert_eq!(token.decrypt(&throwaway, &sealed, b"").unwrap(), b"x");
        }
        Err(Error::Unexpected { .. }) => {
            eprintln!("the token makes no GCM IV: HSM_SIDECAR_GCM_IV=random");
        }
        Err(other) => panic!("neither an IV nor the zero IV: {other}"),
    }
}

/// TASK-389 #3: a key that is asked for and not there is made, and asked for again is the
/// same key; the same label on another curve is refused, not a second key. A label outside
/// its grammar is refused before the token sees it.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_3_a_key_asked_for_is_made_once_and_found_again() {
    let token = token();
    let made = token.signing_key("made-once", Curve::P256).unwrap();
    let found = token.signing_key("made-once", Curve::P256).unwrap();
    assert_eq!(
        token.public_point(&made).unwrap(),
        token.public_point(&found).unwrap()
    );
    assert!(matches!(
        token.signing_key("made-once", Curve::P384),
        Err(Error::KeyMismatch { .. })
    ));
    // Another session sees the same key: it is a token object, not a session object.
    let other = self::token();
    let seen = other.signing_key("made-once", Curve::P256).unwrap();
    assert_eq!(
        token.public_point(&made).unwrap(),
        other.public_point(&seen).unwrap()
    );

    for label in ["", "with space", "tab\t", "ä", &"x".repeat(65)] {
        assert!(
            matches!(token.signing_key(label, Curve::P256), Err(Error::Input(_))),
            "{label:?}"
        );
        assert!(
            matches!(token.key_encryption_key(label), Err(Error::Input(_))),
            "{label:?}"
        );
    }
}

/// TASK-389 #7: SoftHSM2 returns CKA_EC_POINT DER-wrapped in an OCTET STRING, as PKCS#11
/// specifies; the adapter gives out the uncompressed SEC1 point either way.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_7_the_public_point_is_der_wrapped_and_unwrapped_for_the_caller() {
    let token = token();
    for curve in [Curve::P256, Curve::P384] {
        let key = token
            .signing_key(&format!("point-{curve:?}"), curve)
            .unwrap();
        assert!(token.ec_point_is_wrapped(&key).unwrap(), "{curve:?}");
        let point = token.public_point(&key).unwrap();
        assert_eq!(point.len(), 1 + 2 * curve.field_len(), "{curve:?}");
        assert_eq!(point[0], 0x04, "{curve:?}");
    }
}

/// TASK-389: an error names the operation, the key and the PKCS#11 return code, and holds
/// no data.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_an_error_names_the_operation_the_key_and_the_return_code() {
    let token = token();
    let key = token.key_encryption_key("named-in-errors").unwrap();
    let sealed = token
        .encrypt(
            &key,
            b"plaintext-in-no-error",
            b"aad-in-no-error",
            Iv::Random,
        )
        .unwrap();
    let error = token
        .decrypt(&key, &sealed, b"other-aad-in-no-error")
        .unwrap_err()
        .to_string();
    assert!(error.contains("decrypt"), "{error}");
    assert!(error.contains("named-in-errors"), "{error}");
    assert!(error.contains("PKCS#11 "), "{error}");
    assert!(!error.contains("in-no-error"), "{error}");
}

/// TASK-389: a key found through one session of a pool signs through every other, since a
/// token object has one handle in all sessions of the application; callers on several
/// threads share the pool's sessions, and each signature verifies.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_a_pool_lends_its_sessions_to_callers_on_several_threads() {
    let pool = module()
        .pool(TOKEN, &user_pin(), NonZeroUsize::new(3).unwrap())
        .unwrap();
    assert_eq!(pool.size(), 3);
    let wait = Duration::from_secs(10);
    let key = pool
        .with(wait, |token| token.signing_key("pooled", Curve::P256))
        .unwrap();
    let digest = sha256(b"signed through a pool");
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..20 {
                    pool.with(wait, |token| {
                        let signature = token.sign(&key, &digest)?;
                        assert!(verifies(token, &key, &digest, &signature));
                        Ok(())
                    })
                    .unwrap();
                }
            });
        }
    });
}

/// TASK-389: a caller that finds no free session within its wait is refused with Busy,
/// rather than queued without bound; the session given back serves the next caller.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_a_caller_waits_for_a_session_only_as_long_as_it_says() {
    let pool = module()
        .pool(TOKEN, &user_pin(), NonZeroUsize::new(1).unwrap())
        .unwrap();
    let wait = Duration::from_millis(50);
    pool.with(wait, |_held| {
        let refused = pool.with(wait, |_| Ok(())).unwrap_err();
        assert!(matches!(refused, Error::Busy(w) if w == wait), "{refused}");
        Ok(())
    })
    .unwrap();
    pool.with(wait, |_| Ok(())).unwrap();
}

/// TASK-389 #4, rule 4: a key found on the token is served only if it is what the list says
/// and stays there. An AES-128 key, or an extractable one, under the label of an AES-256
/// key-encryption key is refused, and so is an extractable private signing key; the key is
/// not made anew in its place.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_4_a_found_key_that_is_not_what_was_asked_is_refused() {
    let token = token();
    token.make_unfit_secret_key("unfit-kek").unwrap();
    for refused in [
        token.find_key_encryption_key("unfit-kek").map(drop),
        token.key_encryption_key("unfit-kek").map(drop),
    ] {
        assert!(
            matches!(refused, Err(Error::KeyMismatch { .. })),
            "{refused:?}"
        );
    }
    token
        .make_unfit_signing_key("unfit-sig", Curve::P256)
        .unwrap();
    for refused in [
        token.find_signing_key("unfit-sig", Curve::P256).map(drop),
        token.signing_key("unfit-sig", Curve::P256).map(drop),
    ] {
        assert!(
            matches!(refused, Err(Error::KeyMismatch { .. })),
            "{refused:?}"
        );
    }
}

/// TASK-389 #8: a decryption that fails leaves the next one on the same pool working. The
/// session it failed on is unsettled and replaced: Utimaco CryptoServer keeps a failed
/// decryption open on its session, and every later one there fails with CKR_ARGUMENTS_BAD.
#[test]
#[ignore = "needs TI_HSM_PKCS11_MODULE_PATH: just hsm-sidecar-softhsm2"]
fn task_389_8_a_failed_decryption_does_not_spoil_the_session_for_the_next() {
    let wait = Duration::from_secs(5);
    let pool = module()
        .pool(TOKEN, &user_pin(), NonZeroUsize::new(1).unwrap())
        .unwrap();
    let key = pool
        .with(wait, |token| token.key_encryption_key("after-a-failure"))
        .unwrap();
    let sealed = pool
        .with(wait, |token| {
            token.encrypt(&key, b"a data key", b"row 1", Iv::Random)
        })
        .unwrap();
    for _ in 0..2 {
        let refused = pool
            .with(wait, |token| {
                let refused = token.decrypt(&key, &sealed, b"row 2");
                assert!(token.unsettled());
                refused
            })
            .unwrap_err();
        assert!(refused.not_authentic(), "{refused}");
        let opened = pool.with(wait, |token| token.decrypt(&key, &sealed, b"row 1"));
        assert_eq!(opened.unwrap(), b"a data key");
    }
}
