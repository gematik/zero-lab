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

//! The messages of `hsm-proxy.proto` in proto3's JSON mapping (HP-2, HP-3 of
//! `docs/http-profile.md`) and the errors as `google.rpc.Status` (HP-4): what the transport
//! reads from a request body and writes back. No I/O; the fuzz targets drive the readers.
//!
//! A message read keeps an enum as its number, as the proto's open enums do; whether the
//! operation takes that value is the transport's to decide.

use base64ct::{Base64, Base64Unpadded, Base64UrlUnpadded, Encoding as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::keys_file::{MAX_KEY_ID_LEN, addressable};

/// The `google.rpc.Code` values the sidecar answers with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// 3: the request is not one the operation takes.
    InvalidArgument,
    /// 5: no such key, certificate or operation.
    NotFound,
    /// 7: the caller may not use the key (A_28830).
    PermissionDenied,
    /// 8: the request is larger than the sidecar reads.
    ResourceExhausted,
    /// 9: the key exists but is not for this operation.
    FailedPrecondition,
    /// 12: an algorithm the interface names that this sidecar does not offer.
    Unimplemented,
    /// 13: the sidecar or its store did something it should not.
    Internal,
    /// 14: the store is busy or away, or the sidecar is ending.
    Unavailable,
    /// 16: over mTLS, no client certificate of the allowlist.
    Unauthenticated,
}

impl Code {
    /// The number `google.rpc.Code` gives it.
    #[must_use]
    pub fn number(self) -> u8 {
        match self {
            Code::InvalidArgument => 3,
            Code::NotFound => 5,
            Code::PermissionDenied => 7,
            Code::ResourceExhausted => 8,
            Code::FailedPrecondition => 9,
            Code::Unimplemented => 12,
            Code::Internal => 13,
            Code::Unavailable => 14,
            Code::Unauthenticated => 16,
        }
    }

    /// The HTTP status `google/rpc/code.proto` maps it to, as transcoders answer it.
    #[must_use]
    pub fn http_status(self) -> u16 {
        match self {
            Code::InvalidArgument | Code::FailedPrecondition => 400,
            Code::Unauthenticated => 401,
            Code::PermissionDenied => 403,
            Code::NotFound => 404,
            Code::ResourceExhausted => 429,
            Code::Internal => 500,
            Code::Unimplemented => 501,
            Code::Unavailable => 503,
        }
    }
}

/// A refusal: a `google.rpc.Status` without details. The message names the operation and the
/// key, never data of the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// The code.
    pub code: Code,
    /// What was refused, for a person.
    pub message: String,
}

impl Status {
    /// A status of `code` saying `message`.
    pub fn new(code: Code, message: impl Into<String>) -> Status {
        Status {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Status {
        Status::new(Code::InvalidArgument, message)
    }

    /// The status as JSON: `{"code":3,"message":"…"}`.
    #[must_use]
    pub fn to_json(&self) -> String {
        #[derive(Serialize)]
        struct Wire<'a> {
            code: u8,
            message: &'a str,
        }
        serde_json::to_string(&Wire {
            code: self.code.number(),
            message: &self.message,
        })
        // Two plain fields always serialize; the fallback keeps the code if they did not.
        .unwrap_or_else(|_| format!(r#"{{"code":{}}}"#, self.code.number()))
    }
}

/// Bytes in proto3's JSON mapping: read from standard or URL-safe base64, padded or not;
/// padding, where present, is exact.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let unpadded = text.trim_end_matches('=');
    let padding = text.len() - unpadded.len();
    if padding > 0 && padding != (4 - unpadded.len() % 4) % 4 {
        return None;
    }
    if unpadded.contains(['-', '_']) {
        Base64UrlUnpadded::decode_vec(unpadded).ok()
    } else {
        Base64Unpadded::decode_vec(unpadded).ok()
    }
}

fn bytes<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error> {
    Option::<String>::deserialize(deserializer)?
        .map(|text| {
            decode_base64(&text)
                .ok_or_else(|| serde::de::Error::custom("a bytes field is not base64"))
        })
        .transpose()
}

/// An enum's value as JSON writes it: its name or its number.
#[derive(Deserialize)]
#[serde(untagged)]
enum EnumValue {
    Name(String),
    Number(i64),
}

fn enum_value<'de, D: Deserializer<'de>>(
    deserializer: D,
    names: &[(&str, i32)],
) -> Result<Option<i32>, D::Error> {
    match Option::<EnumValue>::deserialize(deserializer)? {
        None => Ok(None),
        Some(EnumValue::Number(number)) => i32::try_from(number)
            .map(Some)
            .map_err(|_| serde::de::Error::custom("an enum number out of range")),
        Some(EnumValue::Name(name)) => names
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, number)| Some(*number))
            .ok_or_else(|| serde::de::Error::custom("an enum name the proto does not define")),
    }
}

/// `DigestAlgorithm`.
const DIGEST_ALGORITHMS: &[(&str, i32)] =
    &[("NONE", 0), ("SHA256", 1), ("SHA384", 2), ("SHA512", 3)];

/// `SymmetricEncryptionAlgorithm`.
const SYMMETRIC_ALGORITHMS: &[(&str, i32)] =
    &[("SYMMETRIC_ENCRYPTION_UNSPECIFIED", 0), ("AES_256_GCM", 1)];

fn digest_algorithm<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i32>, D::Error> {
    enum_value(deserializer, DIGEST_ALGORITHMS)
}

fn symmetric_algorithm<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<i32>, D::Error> {
    enum_value(deserializer, SYMMETRIC_ALGORITHMS)
}

/// `SignRequest`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignRequest {
    /// `key_id`.
    pub key_id: String,
    /// `data`.
    pub data: Vec<u8>,
    /// `algorithm`, a `DigestAlgorithm`.
    pub algorithm: i32,
}

/// `EncryptRequest`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncryptRequest {
    /// `key_id`.
    pub key_id: String,
    /// `plaintext`.
    pub plaintext: Vec<u8>,
    /// `algorithm`, a `SymmetricEncryptionAlgorithm`.
    pub algorithm: i32,
    /// `associated_data`.
    pub associated_data: Vec<u8>,
}

/// `DecryptRequest`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecryptRequest {
    /// `key_id`.
    pub key_id: String,
    /// `ciphertext`.
    pub ciphertext: Vec<u8>,
    /// `algorithm`, a `SymmetricEncryptionAlgorithm`.
    pub algorithm: i32,
    /// `iv`.
    pub iv: Vec<u8>,
    /// `tag`.
    pub tag: Vec<u8>,
    /// `associated_data`.
    pub associated_data: Vec<u8>,
}

// A missing field and `null` both read as the field's default (proto3's JSON mapping).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignWire {
    #[serde(rename = "keyId", alias = "key_id", default)]
    key_id: Option<String>,
    #[serde(default, deserialize_with = "bytes")]
    data: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "digest_algorithm")]
    algorithm: Option<i32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptWire {
    #[serde(rename = "keyId", alias = "key_id", default)]
    key_id: Option<String>,
    #[serde(default, deserialize_with = "bytes")]
    plaintext: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "symmetric_algorithm")]
    algorithm: Option<i32>,
    #[serde(
        rename = "associatedData",
        alias = "associated_data",
        default,
        deserialize_with = "bytes"
    )]
    associated_data: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecryptWire {
    #[serde(rename = "keyId", alias = "key_id", default)]
    key_id: Option<String>,
    #[serde(default, deserialize_with = "bytes")]
    ciphertext: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "symmetric_algorithm")]
    algorithm: Option<i32>,
    #[serde(default, deserialize_with = "bytes")]
    iv: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "bytes")]
    tag: Option<Vec<u8>>,
    #[serde(
        rename = "associatedData",
        alias = "associated_data",
        default,
        deserialize_with = "bytes"
    )]
    associated_data: Option<Vec<u8>>,
}

/// One JSON object of `T`'s shape; the message names the line and column, never the value
/// found there, so no request data leaves through an error (HP-3).
fn read<'a, T: Deserialize<'a>>(body: &'a [u8], message: &str) -> Result<T, Status> {
    let refused = |line: usize, column: usize| {
        Status::invalid(format!(
            "the body is not a {message} in proto3's JSON mapping (line {line}, column {column})"
        ))
    };
    // serde's derived structs also take a JSON array of the fields in order; the mapping
    // has a message only as an object.
    let first = body
        .iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
    if first != Some(&b'{') {
        return Err(refused(1, 1));
    }
    serde_json::from_slice(body).map_err(|e| refused(e.line(), e.column()))
}

/// A `key_id` the sidecar can serve (HP-5).
///
/// # Errors
///
/// [`Code::InvalidArgument`] for any other.
pub fn key_id(key_id: String) -> Result<String, Status> {
    if addressable(&key_id) {
        Ok(key_id)
    } else {
        Err(Status::invalid(format!(
            "a key_id is 1 to {MAX_KEY_ID_LEN} of A-Z, a-z, 0-9, '-', '.', '_' and '~'"
        )))
    }
}

/// Reads a `SignRequest`.
///
/// # Errors
///
/// [`Code::InvalidArgument`] for a body that is not one, or a `key_id` the sidecar cannot
/// serve.
pub fn sign_request(body: &[u8]) -> Result<SignRequest, Status> {
    let wire: SignWire = read(body, "SignRequest")?;
    Ok(SignRequest {
        key_id: key_id(wire.key_id.unwrap_or_default())?,
        data: wire.data.unwrap_or_default(),
        algorithm: wire.algorithm.unwrap_or_default(),
    })
}

/// Reads an `EncryptRequest`.
///
/// # Errors
///
/// As [`sign_request`].
pub fn encrypt_request(body: &[u8]) -> Result<EncryptRequest, Status> {
    let wire: EncryptWire = read(body, "EncryptRequest")?;
    Ok(EncryptRequest {
        key_id: key_id(wire.key_id.unwrap_or_default())?,
        plaintext: wire.plaintext.unwrap_or_default(),
        algorithm: wire.algorithm.unwrap_or_default(),
        associated_data: wire.associated_data.unwrap_or_default(),
    })
}

/// Reads a `DecryptRequest`.
///
/// # Errors
///
/// As [`sign_request`].
pub fn decrypt_request(body: &[u8]) -> Result<DecryptRequest, Status> {
    let wire: DecryptWire = read(body, "DecryptRequest")?;
    Ok(DecryptRequest {
        key_id: key_id(wire.key_id.unwrap_or_default())?,
        ciphertext: wire.ciphertext.unwrap_or_default(),
        algorithm: wire.algorithm.unwrap_or_default(),
        iv: wire.iv.unwrap_or_default(),
        tag: wire.tag.unwrap_or_default(),
        associated_data: wire.associated_data.unwrap_or_default(),
    })
}

#[allow(
    clippy::ptr_arg,
    reason = "serde's serialize_with hands the field as it is declared"
)]
fn base64<S: Serializer>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&Base64::encode_string(bytes))
}

/// `SignResponse`; fields at their default are left out, as proto3's JSON mapping writes.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SignResponse {
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "base64")]
    pub(crate) signature: Vec<u8>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) key_id: String,
}

/// `GetPublicKeyResponse`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GetPublicKeyResponse {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) public_key_pem: String,
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "base64")]
    pub(crate) public_key_der: Vec<u8>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) jwk_json: String,
}

/// `EncryptResponse`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EncryptResponse {
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "base64")]
    pub(crate) ciphertext: Vec<u8>,
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "base64")]
    pub(crate) iv: Vec<u8>,
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "base64")]
    pub(crate) tag: Vec<u8>,
}

/// `DecryptResponse`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DecryptResponse {
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "base64")]
    pub(crate) plaintext: Vec<u8>,
}

/// `GetCertificateResponse`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GetCertificateResponse {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) certificate_pem: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) certificate_chain_pem: Vec<String>,
}

/// `HealthCheckResponse`; `status` by its name, never `UNKNOWN`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HealthCheckResponse {
    pub(crate) status: &'static str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub(crate) version: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) hsm_info: String,
}

/// A response as JSON.
///
/// # Errors
///
/// [`Code::Internal`] if it does not serialize, which plain fields never fail to.
pub(crate) fn write(response: &impl Serialize) -> Result<String, Status> {
    serde_json::to_string(response)
        .map_err(|_| Status::new(Code::Internal, "the response does not serialize"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HP-2: bytes are read from standard or URL-safe base64, padded or not, and a wrong
    /// padding or alphabet is refused; they are written in standard base64 with padding.
    #[test]
    fn hp_2_bytes_are_base64_of_either_alphabet_padded_or_not() {
        let bytes = [0xfb, 0xff, 0xbf];
        for text in ["+/+/", "-_-_"] {
            assert_eq!(decode_base64(text), Some(vec![0xfb, 0xff, 0xbf]), "{text}");
        }
        for text in ["+w==", "+w", "-w", "-w=="] {
            assert_eq!(decode_base64(text), Some(vec![0xfb]), "{text}");
        }
        assert_eq!(decode_base64(""), Some(Vec::new()));
        for text in ["+w=", "+w===", "+-/_", "a", "a===", "QQ=\n", "Q Q=="] {
            assert_eq!(decode_base64(text), None, "{text:?}");
        }
        let written = write(&DecryptResponse {
            plaintext: bytes.to_vec(),
        })
        .unwrap();
        assert_eq!(written, r#"{"plaintext":"+/+/"}"#);
        let written = write(&DecryptResponse {
            plaintext: vec![0xfb],
        })
        .unwrap();
        assert_eq!(written, r#"{"plaintext":"+w=="}"#);
    }

    /// HP-2: names are read in lowerCamelCase and as the proto writes them; a field missing
    /// or null is its default; an enum is read by its name or its number.
    #[test]
    fn hp_2_names_of_either_form_defaults_and_enums_by_name_or_number() {
        let camel = encrypt_request(
            br#"{"keyId":"kek","plaintext":"AQ==","algorithm":"AES_256_GCM","associatedData":"Ag=="}"#,
        )
        .unwrap();
        let snake = encrypt_request(
            br#"{"key_id":"kek","plaintext":"AQ","algorithm":1,"associated_data":"Ag"}"#,
        )
        .unwrap();
        assert_eq!(camel, snake);
        assert_eq!(
            camel,
            EncryptRequest {
                key_id: "kek".to_owned(),
                plaintext: vec![1],
                algorithm: 1,
                associated_data: vec![2],
            }
        );
        let defaults =
            sign_request(br#"{"keyId":"sig-p256","data":null,"algorithm":null}"#).unwrap();
        assert_eq!(
            defaults,
            SignRequest {
                key_id: "sig-p256".to_owned(),
                ..SignRequest::default()
            }
        );
        assert_eq!(
            sign_request(br#"{"keyId":"a","algorithm":"SHA384"}"#)
                .unwrap()
                .algorithm,
            2
        );
        // An open enum keeps a number the proto does not name; the operation refuses it.
        assert_eq!(
            sign_request(br#"{"keyId":"a","algorithm":99}"#)
                .unwrap()
                .algorithm,
            99
        );
    }

    /// HP-2: what is written leaves out fields at their default and names the others in
    /// lowerCamelCase.
    #[test]
    fn hp_2_fields_at_their_default_are_not_written() {
        assert_eq!(
            write(&GetCertificateResponse {
                certificate_pem: "PEM".to_owned(),
                certificate_chain_pem: Vec::new(),
            })
            .unwrap(),
            r#"{"certificatePem":"PEM"}"#
        );
        assert_eq!(
            write(&HealthCheckResponse {
                status: "SERVING",
                version: "1",
                hsm_info: String::new(),
            })
            .unwrap(),
            r#"{"status":"SERVING","version":"1"}"#
        );
    }

    /// HP-3: an unknown field, a field twice (in either form), an enum name the proto does not
    /// define, a body that is not one JSON object, or anything after it is refused with
    /// INVALID_ARGUMENT, and the message carries none of the values sent.
    #[test]
    fn hp_3_unknown_and_duplicate_fields_and_other_bodies_are_refused() {
        for body in [
            &br#"{"keyId":"a","digest":"SHA256"}"#[..],
            br#"{"keyId":"a","key_id":"b"}"#,
            br#"{"keyId":"a","keyId":"a"}"#,
            br#"{"keyId":"a","algorithm":"SHA3_256"}"#,
            br#"{"keyId":"a","algorithm":4294967296}"#,
            br#"{"keyId":"a","data":"not base64!"}"#,
            br#"{"keyId":"a","data":7}"#,
            br#"["a"]"#,
            br#""a""#,
            b"",
            b"{}{}",
            br#"{"keyId":"a"} x"#,
            b"\xff",
        ] {
            let refused = sign_request(body).unwrap_err();
            assert_eq!(refused.code, Code::InvalidArgument, "{body:?}");
            assert!(!refused.message.contains("SHA3"), "{}", refused.message);
            assert!(
                !refused.message.contains("not base64!"),
                "{}",
                refused.message
            );
        }
    }

    /// HP-4: a refusal is a `google.rpc.Status` in JSON, its HTTP status the one
    /// `google/rpc/code.proto` maps its code to.
    #[test]
    fn hp_4_a_refusal_is_a_google_rpc_status_with_the_mapped_http_status() {
        let status = Status::new(Code::FailedPrecondition, "key \"kek\" is not for signing");
        let json: serde_json::Value = serde_json::from_str(&status.to_json()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"code": 9, "message": "key \"kek\" is not for signing"})
        );
        for (code, number, http) in [
            (Code::InvalidArgument, 3, 400),
            (Code::NotFound, 5, 404),
            (Code::PermissionDenied, 7, 403),
            (Code::ResourceExhausted, 8, 429),
            (Code::FailedPrecondition, 9, 400),
            (Code::Unimplemented, 12, 501),
            (Code::Internal, 13, 500),
            (Code::Unavailable, 14, 503),
            (Code::Unauthenticated, 16, 401),
        ] {
            assert_eq!(
                (code.number(), code.http_status()),
                (number, http),
                "{code:?}"
            );
        }
    }

    /// HP-5: a key_id in a body is held to the same characters as one in a path.
    #[test]
    fn hp_5_a_key_id_in_a_body_is_unreserved_characters() {
        for body in [
            &br#"{"keyId":""}"#[..],
            b"{}",
            br#"{"keyId":"a b"}"#,
            br#"{"keyId":"a/b"}"#,
        ] {
            assert_eq!(
                decrypt_request(body).unwrap_err().code,
                Code::InvalidArgument,
                "{body:?}"
            );
        }
    }
}
