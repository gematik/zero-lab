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

//! Interop with gematik's libasl on its own bytes (`go/epa/vau/testdata/libasl`): every
//! message decodes, re-encodes to the same bytes where the message is the client's to
//! write, and the one vector outside strict CBOR is refused.

use std::path::PathBuf;

use ti_asl_client::messages::{
    Message1, Message2, Message3, Message4, PublicKeys, SignedPublicKeys,
};
use ti_asl_client::{DecodeError, Error, Message};

fn vector(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../go/epa/vau/testdata/libasl")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A_26932: libasl's messages 1, from its client and as its server received them, decode
/// and re-encode byte for byte: the client writes message 1 as libasl does.
#[test]
fn a_26932_libasl_messages_1_decode_and_reencode() {
    for name in [
        "client_m1.cbor",
        "client_m1_b.cbor",
        "server_m1.cbor",
        "server_m1_2.cbor",
    ] {
        let bytes = vector(name);
        let message = Message1::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(message.encode(), bytes, "{name}");
    }
}

/// A_26935: libasl's messages 2 decode.
#[test]
fn a_26935_libasl_messages_2_decode() {
    for name in ["client_m2.cbor", "server_m2.cbor"] {
        let bytes = vector(name);
        let message = Message2::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(message.encode(), bytes, "{name}");
    }
}

/// A_26937: libasl's messages 3 decode and re-encode byte for byte.
#[test]
fn a_26937_libasl_messages_3_decode_and_reencode() {
    for name in ["client_m3.cbor", "server_m3.cbor"] {
        let bytes = vector(name);
        let message = Message3::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(message.encode(), bytes, "{name}");
    }
}

/// A_26921, doc-9 R8: libasl's signed keys decode, their `ocsp_response: null` as absent,
/// and so do the public keys inside them.
#[test]
fn a_26921_libasl_signed_keys_decode() {
    let signed = SignedPublicKeys::decode(&vector("signed_asl_keys.cbor")).unwrap();
    assert_eq!(signed.ocsp_response, None);
    let keys = PublicKeys::decode(&signed.signed_pub_keys).unwrap();
    assert!(keys.exp > keys.iat);
}

/// doc-9 R8, RFC 8949 §4.2.1: libasl's client test vector of message 4 is a map of
/// indefinite length, which strict CBOR refuses; libasl's server writes definite maps.
#[test]
fn rfc_8949_4_2_1_libasls_indefinite_message_4_is_refused() {
    assert_eq!(
        Message4::decode(&vector("client_m4.cbor")),
        Err(Error::Decode {
            message: Message::M4,
            reason: DecodeError::IndefiniteLength,
        })
    );
}
