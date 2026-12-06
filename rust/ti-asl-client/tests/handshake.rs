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

//! The client against the test's server unit, in one process and without a listener
//! (doc-9 R4): the whole handshake and records, the hostile lengths of doc-9 R1, the key
//! checks of doc-9 R2 and each check of A_26938 under enforce.
//!
//! Each length of doc-9 R1 has a test of its own, named after A_26924: the length the peer
//! chose is answered with the table's code, never a panic (backlog doc-8, findings 1 and
//! 2).

mod support;

use std::time::Duration;

use p256::ecdsa::signature::Signer as _;
use ti_asl_client::handshake::{self, Config};
use ti_asl_client::verify::{Check, Outcome, SignatureFormat, Verification};
use ti_asl_client::{DecodeError, Error, ErrorCode, KeyOf, Message, Tier, Timestamp, inner};

use support::pki::{self, Leaf, Status};
use support::server::{Server, SignatureForm, V};
use support::{connect, enforce, now, to_keys, trust, trust_with};

fn random(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

/// doc-9 R4, A_26922, A_26928, A_26930: client unit against server unit, the CertData
/// fetched at the path the client names.
/// A_26932 to A_26941, A_26927 to A_26931: a handshake under enforce with every check
/// holding, message 3 saying ERP and ESO false, then a request and its response through
/// the channel, framed by the client.
#[test]
fn a_26937_the_client_completes_a_handshake_and_exchanges_records() {
    let server = Server::new();
    let (session, channel) = connect(&server, enforce(&server)).unwrap();
    assert_eq!(session.cid(), server.cid);
    assert_eq!(session.key_id(), &channel.key_id);
    assert!(
        session.key_report().all_held(),
        "{:?}",
        session.key_report()
    );

    let request = inner::request("POST", "/fhir/Task", "zeta.example", &[], b"{}").unwrap();
    let sealed = session.seal(&request).unwrap();
    let (counter, plaintext) = channel.open_request(&sealed.record).unwrap();
    assert_eq!(counter, 1);
    assert_eq!(plaintext, request);
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let record = channel.respond(0, counter, response);
    assert_eq!(
        session.open(sealed.pending, &record).unwrap().as_slice(),
        response
    );
}

/// A_26931: a response to another request of the session does not pass for this one's.
#[test]
fn a_26931_a_response_to_another_request_is_refused() {
    let server = Server::new();
    let (session, channel) = connect(&server, enforce(&server)).unwrap();
    let first = session.seal(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let second = session.seal(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let answer_to_first = channel.respond(0, 1, b"first");
    assert_eq!(
        session
            .open(second.pending, &answer_to_first)
            .unwrap_err()
            .code(),
        Some(ErrorCode::BadFormat)
    );
    assert_eq!(
        session
            .open(first.pending, &answer_to_first)
            .unwrap()
            .as_slice(),
        b"first"
    );
}

/// A_26924, doc-9 R1: a record of 71 bytes from the server is refused with code 6.
#[test]
fn a_26924_a_record_of_71_bytes_is_refused() {
    let server = Server::new();
    let (session, channel) = connect(&server, enforce(&server)).unwrap();
    let sealed = session.seal(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let record = channel.respond(0, 1, b"x");
    assert_eq!(record.len(), 72);
    let error = session.open(sealed.pending, &record[..71]).unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::BadFormat));
}

/// Message 2 with `edit` applied, as far as the client takes it.
fn m2_edited(edit: impl FnOnce(&mut V)) -> Error {
    let server = Server::new();
    to_keys(&server, enforce(&server), edit).unwrap_err()
}

/// The signed keys' inner map with `edit` applied, as far as the client takes it.
fn keys_edited(edit: impl FnOnce(&mut V)) -> Error {
    let mut server = Server::new();
    edit(&mut server.keys);
    to_keys(&server, enforce(&server), |_| {}).unwrap_err()
}

/// Message 4 whose key confirmation is `len` random bytes.
fn m4_of(len: usize) -> Error {
    let server = Server::new();
    let (client, state) = to_keys(&server, enforce(&server), |_| {}).unwrap();
    let (client, m3) = client
        .finish_keys(Some(&server.cert_data()), now())
        .unwrap();
    state.answer_m3(&server, &m3).unwrap();
    let m4 = V::Map(vec![
        ("MessageType".into(), V::Text("M4".into())),
        ("AEAD_ct_key_confirmation".into(), V::Bytes(random(len))),
    ]);
    client.receive_m4(&m4.encode()).unwrap_err()
}

/// A_26924: `error` carries `code` of the table.
fn assert_code(error: &Error, code: ErrorCode) {
    assert_eq!(error.code(), Some(code), "{error:?}");
}

/// doc-9 R1.
#[test]
fn a_26924_a_key_confirmation_of_27_bytes_is_refused() {
    assert_code(&m4_of(27), ErrorCode::GcmFail);
}

/// doc-9 R1.
#[test]
fn a_26924_a_key_confirmation_of_59_bytes_is_refused() {
    assert_code(&m4_of(59), ErrorCode::GcmFail);
}

/// doc-9 R1.
#[test]
fn a_26924_a_key_confirmation_of_61_bytes_is_refused() {
    assert_code(&m4_of(61), ErrorCode::GcmFail);
}

/// doc-9 R1.
#[test]
fn a_26924_an_aead_ct_of_0_bytes_is_refused() {
    assert_code(
        &m2_edited(|m| *m.get("AEAD_ct") = V::Bytes(random(0))),
        ErrorCode::GcmFail,
    );
}

/// doc-9 R1.
#[test]
fn a_26924_an_aead_ct_of_5_bytes_is_refused() {
    assert_code(
        &m2_edited(|m| *m.get("AEAD_ct") = V::Bytes(random(5))),
        ErrorCode::GcmFail,
    );
}

/// doc-9 R1.
#[test]
fn a_26924_an_aead_ct_of_27_bytes_is_refused() {
    assert_code(
        &m2_edited(|m| *m.get("AEAD_ct") = V::Bytes(random(27))),
        ErrorCode::GcmFail,
    );
}

/// doc-9 R1.
#[test]
fn a_26924_an_ecdh_ct_x_of_31_bytes_is_refused() {
    assert_code(
        &m2_edited(|m| *m.get("ECDH_ct").get("x") = V::Bytes(random(31))),
        ErrorCode::DecodingError,
    );
}

/// doc-9 R1.
#[test]
fn a_26924_an_ecdh_ct_y_of_33_bytes_is_refused() {
    assert_code(
        &m2_edited(|m| *m.get("ECDH_ct").get("y") = V::Bytes(random(33))),
        ErrorCode::DecodingError,
    );
}

/// doc-9 R1.
#[test]
fn a_26924_an_ecdh_pk_x_of_33_bytes_is_refused() {
    assert_code(
        &keys_edited(|k| *k.get("ECDH_PK").get("x") = V::Bytes(random(33))),
        ErrorCode::DecodingError,
    );
}

/// doc-9 R1.
#[test]
fn a_26924_an_ecdh_pk_y_of_31_bytes_is_refused() {
    assert_code(
        &keys_edited(|k| *k.get("ECDH_PK").get("y") = V::Bytes(random(31))),
        ErrorCode::DecodingError,
    );
}

/// doc-9 R1.
#[test]
fn a_26924_an_mlkem_key_of_1183_bytes_is_refused() {
    assert_code(
        &keys_edited(|k| *k.get("ML-KEM-768_PK") = V::Bytes(random(1183))),
        ErrorCode::DecodingError,
    );
}

/// doc-9 R1.
#[test]
fn a_26924_an_mlkem_key_of_1185_bytes_is_refused() {
    assert_code(
        &keys_edited(|k| *k.get("ML-KEM-768_PK") = V::Bytes(random(1185))),
        ErrorCode::DecodingError,
    );
}

/// doc-9 R1.
#[test]
fn a_26924_an_mlkem_ciphertext_of_1087_bytes_is_refused() {
    assert_code(
        &m2_edited(|m| *m.get("ML-KEM-768_ct") = V::Bytes(random(1087))),
        ErrorCode::DecodingError,
    );
}

/// doc-9 R1.
#[test]
fn a_26924_an_mlkem_ciphertext_of_1089_bytes_is_refused() {
    assert_code(
        &m2_edited(|m| *m.get("ML-KEM-768_ct") = V::Bytes(random(1089))),
        ErrorCode::DecodingError,
    );
}

/// doc-9 R1.
#[test]
fn a_26924_a_missing_key_is_answered_with_code_2() {
    assert_code(
        &m2_edited(|m| m.remove("ML-KEM-768_ct")),
        ErrorCode::MissingParameters,
    );
}

/// A_26938, doc-9 R2: an ML-KEM-768 key of 0xff bytes fails the check of FIPS 203 §7.2.
#[test]
fn a_26938_an_mlkem_key_of_0xff_bytes_is_refused() {
    let error = keys_edited(|k| *k.get("ML-KEM-768_PK") = V::Bytes(vec![0xff; 1184]));
    assert_eq!(error, Error::MlKemKey(KeyOf::ServerStatic));
}

/// NIST SP 800-56A §5.6.2.3.
/// A_26938, doc-9 R2: a point that is not on P-256 is refused, the server's semi-static
/// key and its ephemeral one alike.
#[test]
fn a_26938_a_point_not_on_p256_is_refused() {
    let off_curve = |point: &mut V| {
        *point.get("x") = V::Bytes(vec![1; 32]);
        *point.get("y") = V::Bytes(vec![1; 32]);
    };
    assert_eq!(
        keys_edited(|k| off_curve(k.get("ECDH_PK"))),
        Error::EcdhKey(KeyOf::ServerStatic)
    );
    assert_eq!(
        m2_edited(|m| off_curve(m.get("ECDH_ct"))),
        Error::EcdhKey(KeyOf::ServerEphemeral)
    );
}

/// A_26938, doc-9 R2: a `crv` other than P-256 is refused, whatever the coordinates.
#[test]
fn a_26938_a_crv_other_than_p256_is_refused() {
    let p384 = |point: &mut V| *point.get("crv") = V::Text("P-384".into());
    let wrong_crv = |message| Error::Decode {
        message,
        reason: DecodeError::WrongValue("crv"),
    };
    assert_eq!(
        keys_edited(|k| p384(k.get("ECDH_PK"))),
        wrong_crv(Message::Keys)
    );
    assert_eq!(
        m2_edited(|m| p384(m.get("ECDH_ct"))),
        wrong_crv(Message::M2)
    );
}

/// Messages 1 and 2 with `server`, then the client's checks under `config` with the
/// server's CertData; `None` when it would send message 3.
fn refused(server: &Server, config: Config) -> Option<Error> {
    let (client, _) = to_keys(server, config, |_| {}).unwrap();
    client.finish_keys(Some(&server.cert_data()), now()).err()
}

/// A_26938: a check under enforce that does not hold ends the handshake before message 3,
/// and names the check.
fn assert_refused(server: &Server, check: Check) {
    assert_eq!(
        refused(server, enforce(server)),
        Some(Error::ServerKeys(check))
    );
}

/// A_26938: keys whose `exp` is not after now.
#[test]
fn a_26938_keys_past_exp_are_refused() {
    let mut server = Server::new();
    *server.keys.get("exp") = V::Uint(pki::now() - 1);
    assert_refused(&server, Check::Expiry);
}

/// A_26938: a `cert_hash` that is not the CertData certificate's.
#[test]
fn a_26938_a_cert_hash_of_another_certificate_is_refused() {
    let server = Server::new();
    let (client, _) = to_keys(&server, enforce(&server), |m| {
        *m.get("AEAD_ct").get("cert_hash") = V::Bytes(vec![0; 32]);
    })
    .unwrap();
    assert_eq!(
        client
            .finish_keys(Some(&server.cert_data()), now())
            .unwrap_err(),
        Error::ServerKeys(Check::CertHash)
    );
}

/// A_26938: without a CertData nothing about the certificate holds.
#[test]
fn a_26938_no_cert_data_is_refused() {
    let server = Server::new();
    let (client, _) = to_keys(&server, enforce(&server), |_| {}).unwrap();
    assert_eq!(
        client.finish_keys(None, now()).unwrap_err(),
        Error::ServerKeys(Check::CertHash)
    );
}

/// A_26938: a certificate outside its validity period.
#[test]
fn a_26938_an_expired_certificate_is_refused() {
    let server = Server::with_leaf(Leaf {
        validity: pki::expired(),
        ..Leaf::default()
    });
    assert_refused(&server, Check::Validity);
}

/// A_26938: a certificate that does not chain to a root the client trusts.
#[test]
fn a_26938_a_certificate_under_another_root_is_refused() {
    let server = Server::new();
    let other = Server::new();
    let config = Config {
        tier: Tier::NonProd,
        verification: Verification::Enforce(trust(&other, pki::ROLE_ZETA_GUARD)),
    };
    assert_eq!(
        refused(&server, config),
        Some(Error::ServerKeys(Check::Chain))
    );
}

/// A_26938, A_25192-02: a certificate that is not a C.FD.AUT of the component PKI.
#[test]
fn a_26938_a_certificate_of_another_type_is_refused() {
    let server = Server::with_leaf(Leaf {
        cert_type: Leaf::fd_sig(),
        ..Leaf::default()
    });
    assert_refused(&server, Check::ComponentPki);
}

/// A_26938, GS-A_4446, A_27422: a certificate with another role than oid_zeta-guard.
#[test]
fn a_26938_a_certificate_with_another_role_is_refused() {
    let server = Server::with_leaf(Leaf {
        role: Some(pki::ROLE_EPA_VAU),
        ..Leaf::default()
    });
    assert_refused(&server, Check::Role);
    let server = Server::with_leaf(Leaf {
        role: None,
        ..Leaf::default()
    });
    assert_refused(&server, Check::Role);
}

/// A_26938: the role is the client's to choose: the same server passes for a client
/// that wants its role and fails for one that wants another.
#[test]
fn a_26938_the_role_is_the_one_the_client_wants() {
    let server = Server::new();
    let config = |role| Config {
        tier: Tier::NonProd,
        verification: Verification::Enforce(trust(&server, role)),
    };
    assert_eq!(refused(&server, config(pki::ROLE_ZETA_GUARD)), None);
    assert_eq!(
        refused(&server, config(pki::ROLE_EPA_VAU)),
        Some(Error::ServerKeys(Check::Role))
    );
}

/// A_26938: a stapled OCSP response that says revoked.
#[test]
fn a_26938_a_revoked_certificate_is_refused() {
    let mut server = Server::new();
    server.ocsp = Some(server.pki.ocsp(Status::Revoked, Duration::from_mins(5)));
    assert_refused(&server, Check::Ocsp);
}

/// A_26938: a stapled OCSP response that says unknown.
#[test]
fn a_26938_an_unknown_status_is_refused() {
    let mut server = Server::new();
    server.ocsp = Some(server.pki.ocsp(Status::Unknown, Duration::from_mins(5)));
    assert_refused(&server, Check::Ocsp);
}

/// A_26938: a stapled OCSP response older than 24 hours.
#[test]
fn a_26938_an_ocsp_response_older_than_24_hours_is_refused() {
    let mut server = Server::new();
    server.ocsp = Some(server.pki.ocsp(Status::Good, Duration::from_hours(25)));
    assert_refused(&server, Check::Ocsp);
    server.ocsp = Some(server.pki.ocsp(Status::Good, Duration::from_hours(23)));
    assert_eq!(refused(&server, enforce(&server)), None);
}

/// A_26938, doc-9 R8: no stapled OCSP response, written as null as libasl writes it.
#[test]
fn a_26938_a_missing_ocsp_response_is_refused() {
    let mut server = Server::new();
    server.ocsp = None;
    assert_refused(&server, Check::Ocsp);
}

/// A_26938: an OCSP response from another CA's responder is no answer for the certificate.
#[test]
fn a_26938_an_ocsp_response_about_another_certificate_is_refused() {
    let mut server = Server::new();
    let other = Server::new();
    server.ocsp = Some(other.pki.ocsp(Status::Good, Duration::from_mins(5)));
    assert_refused(&server, Check::Ocsp);
}

/// A_26938: a signature over the keys by another key than the certificate's.
#[test]
fn a_26938_a_signature_by_another_key_is_refused() {
    let server = Server::new();
    let (client, _) = to_keys(&server, enforce(&server), |m| {
        let signed = m.get("AEAD_ct");
        let V::Bytes(keys) = signed.get("signed_pub_keys").clone() else {
            unreachable!()
        };
        let signature: p256::ecdsa::Signature = pki::new_key().sign(&keys);
        *signed.get("signature-ES256") = V::Bytes(signature.to_der().as_bytes().to_vec());
    })
    .unwrap();
    assert_eq!(
        client
            .finish_keys(Some(&server.cert_data()), now())
            .unwrap_err(),
        Error::ServerKeys(Check::Signature)
    );
}

/// A_26938: a signature that is no ECDSA signature at all.
#[test]
fn a_26938_a_signature_that_does_not_parse_is_refused() {
    let server = Server::new();
    let (client, _) = to_keys(&server, enforce(&server), |m| {
        *m.get("AEAD_ct").get("signature-ES256") = V::Bytes(vec![0x30, 0x03, 0x02, 0x01]);
    })
    .unwrap();
    assert_eq!(
        client
            .finish_keys(Some(&server.cert_data()), now())
            .unwrap_err(),
        Error::ServerKeys(Check::Signature)
    );
}

/// doc-9 R5: a signature written as `r ‖ s`, as libasl signs, verifies and is reported so.
#[test]
fn a_26938_a_raw_es256_signature_verifies() {
    let mut server = Server::new();
    server.signature = SignatureForm::Raw;
    let (session, _) = connect(&server, enforce(&server)).unwrap();
    assert_eq!(
        session.key_report().signature_format(),
        Some(SignatureFormat::Raw)
    );
}

/// doc-9 R5: a signature written as DER, as ngx_pep signs with OpenSSL, verifies and is
/// reported so.
#[test]
fn a_26938_a_der_es256_signature_verifies() {
    let mut server = Server::new();
    server.signature = SignatureForm::Der;
    let (session, _) = connect(&server, enforce(&server)).unwrap();
    assert_eq!(
        session.key_report().signature_format(),
        Some(SignatureFormat::Der)
    );
}

/// TASK-342: under warn a check that does not hold is reported and the handshake goes on.
#[test]
fn under_warn_a_failed_check_is_reported_and_the_handshake_goes_on() {
    let mut server = Server::new();
    server.ocsp = None;
    let config = Config {
        tier: Tier::NonProd,
        verification: Verification::Warn(Some(trust(&server, pki::ROLE_ZETA_GUARD))),
    };
    let (session, _) = connect(&server, config).unwrap();
    let report = session.key_report();
    assert!(!report.all_held());
    assert_eq!(report.first_gap(), Some(Check::Ocsp));
    assert!(matches!(
        report.outcome(Check::Ocsp),
        Some(Outcome::Failed(_))
    ));
    assert_eq!(report.outcome(Check::Signature), Some(Outcome::Held));
}

/// TASK-342: under warn without trust material the certificate's own checks are not run
/// and say so; under off the client asks for no CertData.
#[test]
fn without_trust_material_the_chain_is_not_checked() {
    let server = Server::new();
    let warn = Config {
        tier: Tier::NonProd,
        verification: Verification::Warn(None),
    };
    let (session, _) = connect(&server, warn).unwrap();
    let report = session.key_report();
    assert_eq!(report.first_gap(), Some(Check::Validity));
    assert!(matches!(
        report.outcome(Check::Chain),
        Some(Outcome::NotChecked(_))
    ));
    assert_eq!(report.outcome(Check::Signature), Some(Outcome::Held));

    let off = Config {
        tier: Tier::NonProd,
        verification: Verification::Off,
    };
    let (client, _) = to_keys(&server, off, |_| {}).unwrap();
    assert_eq!(client.cert_data_path(), None);
}

/// A_26940.
/// A_26941: a key confirmation over another transcript ends the handshake (code 5), and a
/// server that cannot confirm at all gets no session either.
#[test]
fn a_26941_a_key_confirmation_over_another_transcript_is_refused() {
    let server = Server::new();
    let (client, state) = to_keys(&server, enforce(&server), |_| {}).unwrap();
    let (client, m3) = client
        .finish_keys(Some(&server.cert_data()), now())
        .unwrap();
    let (m4, _) = state
        .answer_m3_with(&server, &m3, |hash| hash[0] ^= 1)
        .unwrap();
    let error = client.receive_m4(&m4).unwrap_err();
    assert_eq!(error, Error::Transcript);
    assert_eq!(error.code(), Some(ErrorCode::TranscriptError));
}

/// A_26937: message 3 carries the inner keys and the client's key confirmation the server
/// can check; changed by one byte, the server refuses it.
#[test]
fn a_26937_the_server_checks_the_clients_key_confirmation() {
    let server = Server::new();
    let (client, state) = to_keys(&server, enforce(&server), |_| {}).unwrap();
    let (_, m3) = client
        .finish_keys(Some(&server.cert_data()), now())
        .unwrap();
    let mut changed = ti_asl_client::messages::Message3::decode(&m3).unwrap();
    changed.key_confirmation[20] ^= 1;
    assert!(state.answer_m3(&server, &changed.encode()).is_err());
}

/// A_26936: a missing or malformed CID ends the handshake (code 9).
#[test]
fn a_26936_a_malformed_cid_is_refused() {
    let server = Server::new();
    let (client, m1) = handshake::start(enforce(&server)).unwrap();
    let (m2, _) = server.answer_m1(&m1);
    let error = client.receive_m2(Some("/ASL/a b"), &m2).unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::UnknownCid));
}

/// A_26925, doc-9 R10.
/// A_26924: an error answer of the server is the table's code with its status; its text
/// is the peer's and is not printed.
#[test]
fn a_26924_an_error_answer_is_read_and_not_printed() {
    let body = V::Map(vec![
        ("MessageType".into(), V::Text("Error".into())),
        ("ErrorCode".into(), V::Uint(3)),
        (
            "ErrorMessage".into(),
            V::Text("GCM returns FAIL <script>".into()),
        ),
    ])
    .encode();
    let error = ti_asl_client::messages::peer_error(403, &body);
    assert_eq!(error.code(), Some(ErrorCode::GcmFail));
    let Error::Peer(peer) = &error else {
        panic!("{error:?}")
    };
    assert_eq!(peer.status(), 403);
    assert_eq!(peer.message(), "GCM returns FAIL <script>");
    assert!(!format!("{error} {error:?}").contains("script"));
}

/// doc-9 R7: no state of the handshake prints more than the channel's path.
#[test]
fn no_handshake_state_prints_key_material() {
    let server = Server::new();
    let (client, m1) = handshake::start(enforce(&server)).unwrap();
    assert_eq!(format!("{client:?}"), "AwaitingM2 { .. }");
    let (m2, state) = server.answer_m1(&m1);
    let client = client.receive_m2(Some(&server.cid), &m2).unwrap();
    assert_eq!(
        format!("{client:?}"),
        format!("AwaitingKeys {{ cid: {:?}, .. }}", server.cid)
    );
    let (client, m3) = client
        .finish_keys(Some(&server.cert_data()), now())
        .unwrap();
    assert_eq!(
        format!("{client:?}"),
        format!("AwaitingM4 {{ cid: {:?}, .. }}", server.cid)
    );
    let (m4, _) = state.answer_m3(&server, &m3).unwrap();
    let session = client.receive_m4(&m4).unwrap();
    assert_eq!(
        format!("{session:?}"),
        format!("Session {{ tier: NonProd, cid: {:?}, .. }}", server.cid)
    );
}

/// The decode error of `message` for `reason`.
fn decode(message: Message, reason: DecodeError) -> Error {
    Error::Decode { message, reason }
}

/// A_26935: a message 2 that says it is another message is refused, whatever else it
/// holds (backlog doc-8, finding 6: libasl does not look).
#[test]
fn a_26935_a_message_2_of_another_type_is_refused() {
    assert_eq!(
        m2_edited(|m| *m.get("MessageType") = V::Text("M3".into())),
        decode(Message::M2, DecodeError::WrongValue("MessageType"))
    );
}

/// A_26940: a message 4 that says it is another message is refused before its key
/// confirmation is opened.
#[test]
fn a_26940_a_message_4_of_another_type_is_refused() {
    let server = Server::new();
    let (client, state) = to_keys(&server, enforce(&server), |_| {}).unwrap();
    let (client, m3) = client
        .finish_keys(Some(&server.cert_data()), now())
        .unwrap();
    let (m4, _) = state.answer_m3(&server, &m3).unwrap();
    let m4 = V::Map(vec![
        ("MessageType".into(), V::Text("M2".into())),
        (
            "AEAD_ct_key_confirmation".into(),
            ti_asl_client::messages::Message4::decode(&m4)
                .map(|m| V::Bytes(m.key_confirmation))
                .unwrap(),
        ),
    ]);
    assert_eq!(
        client.receive_m4(&m4.encode()).unwrap_err(),
        decode(Message::M4, DecodeError::WrongValue("MessageType"))
    );
}

/// doc-9 R8: a key the specification does not name is refused in message 2, its point,
/// the signed keys and message 4; only the public keys and an error may carry more.
#[test]
fn doc_9_r8_unknown_keys_are_refused_outside_the_keys_and_errors() {
    let extra = |map: &mut V| {
        let V::Map(entries) = map else {
            panic!("not a map")
        };
        entries.push(("extra".into(), V::Uint(1)));
    };
    let unknown = |message| decode(message, DecodeError::UnknownKey);
    assert_eq!(m2_edited(extra), unknown(Message::M2));
    assert_eq!(m2_edited(|m| extra(m.get("ECDH_ct"))), unknown(Message::M2));
    assert_eq!(
        m2_edited(|m| extra(m.get("AEAD_ct"))),
        unknown(Message::SignedKeys)
    );

    let server = Server::new();
    let (client, _) = to_keys(&server, enforce(&server), |_| {}).unwrap();
    let (client, _) = client
        .finish_keys(Some(&server.cert_data()), now())
        .unwrap();
    let mut m4 = V::Map(vec![
        ("MessageType".into(), V::Text("M4".into())),
        ("AEAD_ct_key_confirmation".into(), V::Bytes(random(60))),
    ]);
    extra(&mut m4);
    assert_eq!(
        client.receive_m4(&m4.encode()).unwrap_err(),
        unknown(Message::M4)
    );
}

/// A_26921: attributes of the public keys the client does not know are ignored, and the
/// handshake completes under enforce.
#[test]
fn a_26921_unknown_attributes_of_the_keys_are_ignored() {
    let mut server = Server::new();
    let V::Map(entries) = &mut server.keys else {
        panic!("not a map")
    };
    entries.push(("ML-DSA-65_PK".into(), V::Bytes(vec![1; 8])));
    let (session, _) = connect(&server, enforce(&server)).unwrap();
    assert!(session.key_report().all_held());
}

/// A_26924: pairs of an error the client does not know are ignored; the code is read.
#[test]
fn a_26924_unknown_pairs_of_an_error_are_ignored() {
    let body = V::Map(vec![
        ("MessageType".into(), V::Text("Error".into())),
        ("ErrorCode".into(), V::Uint(9)),
        ("ErrorMessage".into(), V::Text("unknown CID".into())),
        ("Retry-After".into(), V::Uint(30)),
    ])
    .encode();
    let error = ti_asl_client::messages::peer_error(403, &body);
    assert_eq!(error.code(), Some(ErrorCode::UnknownCid));
}

/// The client's checks at `at`, with the server's CertData; `None` when it would send
/// message 3.
fn refused_at(server: &Server, at: u64) -> Option<Error> {
    let (client, _) = to_keys(server, enforce(server), |_| {}).unwrap();
    client
        .finish_keys(Some(&server.cert_data()), Timestamp(at))
        .err()
}

/// A_26938: `exp` must lie after now: keys whose `exp` is now are refused, a second
/// before it they hold.
#[test]
fn a_26938_keys_whose_exp_is_now_are_refused() {
    let mut server = Server::new();
    let at = pki::now();
    *server.keys.get("exp") = V::Uint(at);
    assert_eq!(
        refused_at(&server, at),
        Some(Error::ServerKeys(Check::Expiry))
    );
    assert_eq!(refused_at(&server, at - 1), None);
}

/// A_26922: a `cdv` of 0 is no CertData version, and names no path to fetch.
#[test]
fn a_26922_a_cdv_of_0_names_no_cert_data() {
    let mut server = Server::new();
    server.cdv = 0;
    let (client, _) = to_keys(&server, enforce(&server), |_| {}).unwrap();
    assert_eq!(client.cert_data_path(), None);
    server.cdv = 7;
    let (client, _) = to_keys(&server, enforce(&server), |_| {}).unwrap();
    assert_eq!(client.cert_data_path(), Some(server.cert_data_path()));
}

/// A_26938: bytes that are no CertData end the handshake under enforce; under warn the
/// report says they did not decode, not that there were none.
#[test]
fn a_26938_a_cert_data_that_does_not_decode() {
    let server = Server::new();
    let (client, _) = to_keys(&server, enforce(&server), |_| {}).unwrap();
    assert!(matches!(
        client.finish_keys(Some(&[0x00]), now()).unwrap_err(),
        Error::Decode {
            message: Message::CertData,
            ..
        }
    ));

    let warn = Config {
        tier: Tier::NonProd,
        verification: Verification::Warn(Some(trust(&server, pki::ROLE_ZETA_GUARD))),
    };
    let (client, _) = to_keys(&server, warn, |_| {}).unwrap();
    let (client, _) = client.finish_keys(Some(&[0x00]), now()).unwrap();
    assert_eq!(
        client.key_report().outcome(Check::CertHash),
        Some(Outcome::Failed("the CertData does not decode"))
    );
    let (client, _) = to_keys(
        &server,
        Config {
            tier: Tier::NonProd,
            verification: Verification::Warn(None),
        },
        |_| {},
    )
    .unwrap();
    let (client, _) = client.finish_keys(None, now()).unwrap();
    assert_eq!(
        client.key_report().outcome(Check::CertHash),
        Some(Outcome::NotChecked("no CertData"))
    );
}

/// TASK-342: under off only the keys must be usable: keys past `exp` complete a
/// handshake outside production, and the report still says so.
#[test]
fn under_off_keys_past_exp_complete_a_handshake() {
    let mut server = Server::new();
    *server.keys.get("exp") = V::Uint(pki::now() - 1);
    let off = Config {
        tier: Tier::NonProd,
        verification: Verification::Off,
    };
    let (session, _) = connect(&server, off).unwrap();
    assert!(matches!(
        session.key_report().outcome(Check::Expiry),
        Some(Outcome::Failed(_))
    ));
    assert_eq!(session.key_report().outcome(Check::CertHash), None);
}

/// A_26941: a key confirmation that opens but holds 31 or 33 bytes is another transcript.
#[test]
fn a_26941_a_key_confirmation_of_31_or_33_bytes_is_refused() {
    for edit in [
        (|hash: &mut Vec<u8>| hash.truncate(31)) as fn(&mut Vec<u8>),
        |hash| hash.push(0),
    ] {
        let server = Server::new();
        let (client, state) = to_keys(&server, enforce(&server), |_| {}).unwrap();
        let (client, m3) = client
            .finish_keys(Some(&server.cert_data()), now())
            .unwrap();
        let (m4, _) = state.answer_m3_with(&server, &m3, edit).unwrap();
        assert_eq!(client.receive_m4(&m4).unwrap_err(), Error::Transcript);
    }
}

/// A_26938: under enforce the certificate's validity period holds even when the host's
/// trust configuration accepts expired certificates elsewhere.
#[test]
fn a_26938_an_expired_certificate_is_refused_whatever_the_trust_allows() {
    let server = Server::with_leaf(Leaf {
        validity: pki::expired(),
        ..Leaf::default()
    });
    let config = Config {
        tier: Tier::NonProd,
        verification: Verification::Enforce(trust_with(&server, pki::ROLE_ZETA_GUARD, |c| {
            c.allow_expired = true;
        })),
    };
    assert_eq!(
        refused(&server, config),
        Some(Error::ServerKeys(Check::Validity))
    );
}

/// A_26938, TASK-342: a production client authenticates its server: it starts only under
/// enforce, and only with trust material ti-pki accepts for production, no TEST-ONLY root.
#[test]
fn a_26938_production_requires_enforce_and_production_trust() {
    let server = Server::new();
    for verification in [
        Verification::Off,
        Verification::Warn(None),
        Verification::Warn(Some(trust(&server, pki::ROLE_ZETA_GUARD))),
        Verification::Enforce(trust(&server, pki::ROLE_ZETA_GUARD)),
    ] {
        let config = Config {
            tier: Tier::Prod,
            verification,
        };
        assert!(
            matches!(handshake::start(config), Err(Error::Config(_))),
            "a production start was let through"
        );
    }
    assert!(handshake::start(enforce(&server)).is_ok());
}
