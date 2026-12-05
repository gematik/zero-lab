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

//! The messages of ZETA/ASL (gemSpec_Krypt chapter 7) and their CBOR form.
//!
//! Each `decode` takes the bytes of one message, strictly (doc-9 R8): only the keys the
//! message has, each once, of their type and, where fixed, of their length. Unknown keys
//! are ignored only where the specification says so: in the public keys (A_26921) and in
//! an error (A_26924). `encode` writes the keys in the specification's order, as libasl
//! does.
//!
//! The client decodes what a server sends and encodes what it sends itself; the other
//! direction, which only the tests' server and the fuzz round trips need, is behind the
//! `test-util` feature.

use crate::cbor::{self, Object, Unknown, Value, Writer};
use crate::error::{DecodeError, Error, Message};

/// The bytes of an ML-KEM-768 encapsulation key (FIPS 203 Table 3).
pub const MLKEM768_KEY_LEN: usize = 1184;
/// The bytes of an ML-KEM-768 ciphertext (FIPS 203 Table 3).
pub const MLKEM768_CT_LEN: usize = 1088;

const MESSAGE_TYPE: &str = "MessageType";
const ECDH_PK: &str = "ECDH_PK";
const ECDH_CT: &str = "ECDH_ct";
const MLKEM_PK: &str = "ML-KEM-768_PK";
const MLKEM_CT: &str = "ML-KEM-768_ct";
const AEAD_CT: &str = "AEAD_ct";
const KEY_CONFIRMATION: &str = "AEAD_ct_key_confirmation";
const P256: &str = "P-256";

/// A P-256 public key as the messages carry it (A_26921): `crv` `"P-256"`, `x` and `y`
/// 32 bytes big-endian. Decoding checks the form only; whether the point is on the curve is
/// checked where it is used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcdhPoint {
    /// The x coordinate.
    pub x: [u8; 32],
    /// The y coordinate.
    pub y: [u8; 32],
}

impl EcdhPoint {
    fn decode(value: Value<'_>) -> Result<EcdhPoint, DecodeError> {
        let mut map = Object::new(value, &["crv", "x", "y"], Unknown::Refuse)?;
        // doc-9 R2: only P-256, whatever the coordinates would fit.
        if map.text("crv")? != P256 {
            return Err(DecodeError::WrongValue("crv"));
        }
        Ok(EcdhPoint {
            x: map.fixed("x")?,
            y: map.fixed("y")?,
        })
    }

    fn encode(&self, w: &mut Writer) {
        w.map(3)
            .text("crv")
            .text(P256)
            .text("x")
            .bytes(&self.x)
            .text("y")
            .bytes(&self.y);
    }
}

fn message<'a>(
    data: &'a [u8],
    message: Message,
    known: &[&str],
    message_type: &'static str,
) -> Result<Object<'a>, Error> {
    let value = cbor::decode(data).map_err(Error::decode(message))?;
    let mut map = Object::new(value, known, Unknown::Refuse).map_err(Error::decode(message))?;
    if map.text(MESSAGE_TYPE).map_err(Error::decode(message))? != message_type {
        return Err(Error::Decode {
            message,
            reason: DecodeError::WrongValue(MESSAGE_TYPE),
        });
    }
    Ok(map)
}

fn mlkem<const N: usize>(
    map: &mut Object<'_>,
    key: &'static str,
) -> Result<Box<[u8; N]>, DecodeError> {
    let bytes = map.bytes(key)?;
    let array: [u8; N] = bytes
        .try_into()
        .map_err(|_| DecodeError::WrongLength(key))?;
    Ok(Box::new(array))
}

/// Message 1 (A_26932): the client's ephemeral public keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message1 {
    /// `ECDH_PK`.
    pub ecdh_pk: EcdhPoint,
    /// `ML-KEM-768_PK`.
    pub mlkem_pk: Box<[u8; MLKEM768_KEY_LEN]>,
}

impl Message1 {
    #[cfg(any(test, feature = "test-util"))]
    /// Decodes message 1.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn decode(data: &[u8]) -> Result<Message1, Error> {
        let mut map = message(data, Message::M1, &[MESSAGE_TYPE, ECDH_PK, MLKEM_PK], "M1")?;
        let decode = Error::decode(Message::M1);
        Ok(Message1 {
            ecdh_pk: EcdhPoint::decode(map.required(ECDH_PK).map_err(&decode)?).map_err(&decode)?,
            mlkem_pk: mlkem(&mut map, MLKEM_PK).map_err(&decode)?,
        })
    }

    /// The message's CBOR.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.map(3).text(MESSAGE_TYPE).text("M1").text(ECDH_PK);
        self.ecdh_pk.encode(&mut w);
        w.text(MLKEM_PK).bytes(&self.mlkem_pk[..]);
        w.finish()
    }
}

/// Message 2 (A_26935): the server's ephemeral ECDH key (`ECDH_ct`, despite the name), the
/// ML-KEM ciphertext to the client's key, and the signed public keys sealed under K1_s2c.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message2 {
    /// `ECDH_ct`.
    pub ecdh_ct: EcdhPoint,
    /// `ML-KEM-768_ct`.
    pub mlkem_ct: Box<[u8; MLKEM768_CT_LEN]>,
    /// `AEAD_ct`.
    pub aead_ct: Vec<u8>,
}

impl Message2 {
    /// Decodes message 2.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn decode(data: &[u8]) -> Result<Message2, Error> {
        let mut map = message(
            data,
            Message::M2,
            &[MESSAGE_TYPE, ECDH_CT, MLKEM_CT, AEAD_CT],
            "M2",
        )?;
        let decode = Error::decode(Message::M2);
        Ok(Message2 {
            ecdh_ct: EcdhPoint::decode(map.required(ECDH_CT).map_err(&decode)?).map_err(&decode)?,
            mlkem_ct: mlkem(&mut map, MLKEM_CT).map_err(&decode)?,
            aead_ct: map.bytes(AEAD_CT).map_err(&decode)?.to_vec(),
        })
    }

    #[cfg(any(test, feature = "test-util"))]
    /// The message's CBOR.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.map(4).text(MESSAGE_TYPE).text("M2").text(ECDH_CT);
        self.ecdh_ct.encode(&mut w);
        w.text(MLKEM_CT)
            .bytes(&self.mlkem_ct[..])
            .text(AEAD_CT)
            .bytes(&self.aead_ct);
        w.finish()
    }
}

/// Message 3 (A_26937): the inner layer sealed under K1_c2s, and the client's transcript
/// hash sealed under K2_c2s_key_confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message3 {
    /// `AEAD_ct`.
    pub aead_ct: Vec<u8>,
    /// `AEAD_ct_key_confirmation`.
    pub key_confirmation: Vec<u8>,
}

impl Message3 {
    #[cfg(any(test, feature = "test-util"))]
    /// Decodes message 3.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn decode(data: &[u8]) -> Result<Message3, Error> {
        let mut map = message(
            data,
            Message::M3,
            &[MESSAGE_TYPE, AEAD_CT, KEY_CONFIRMATION],
            "M3",
        )?;
        let decode = Error::decode(Message::M3);
        Ok(Message3 {
            aead_ct: map.bytes(AEAD_CT).map_err(&decode)?.to_vec(),
            key_confirmation: map.bytes(KEY_CONFIRMATION).map_err(&decode)?.to_vec(),
        })
    }

    /// The message's CBOR.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.map(3)
            .text(MESSAGE_TYPE)
            .text("M3")
            .text(AEAD_CT)
            .bytes(&self.aead_ct)
            .text(KEY_CONFIRMATION)
            .bytes(&self.key_confirmation);
        w.finish()
    }
}

/// The inner layer of message 3 (A_26937): the client's encapsulations to the server's
/// semi-static keys, and `ERP` and `ESO`, which this protocol version sends as false.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message3Inner {
    /// `ECDH_ct`.
    pub ecdh_ct: EcdhPoint,
    /// `ML-KEM-768_ct`.
    pub mlkem_ct: Box<[u8; MLKEM768_CT_LEN]>,
    /// `ERP`, Enforce Replay Protection.
    pub erp: bool,
    /// `ESO`, Enforce Sequence Order.
    pub eso: bool,
}

impl Message3Inner {
    #[cfg(any(test, feature = "test-util"))]
    /// Decodes the inner layer.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn decode(data: &[u8]) -> Result<Message3Inner, Error> {
        let decode = Error::decode(Message::M3Inner);
        let value = cbor::decode(data).map_err(&decode)?;
        let mut map = Object::new(value, &[ECDH_CT, MLKEM_CT, "ERP", "ESO"], Unknown::Refuse)
            .map_err(&decode)?;
        Ok(Message3Inner {
            ecdh_ct: EcdhPoint::decode(map.required(ECDH_CT).map_err(&decode)?).map_err(&decode)?,
            mlkem_ct: mlkem(&mut map, MLKEM_CT).map_err(&decode)?,
            erp: map.bool("ERP").map_err(&decode)?,
            eso: map.bool("ESO").map_err(&decode)?,
        })
    }

    /// The layer's CBOR.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.map(4).text(ECDH_CT);
        self.ecdh_ct.encode(&mut w);
        w.text(MLKEM_CT)
            .bytes(&self.mlkem_ct[..])
            .text("ERP")
            .bool(self.erp)
            .text("ESO")
            .bool(self.eso);
        w.finish()
    }
}

/// Message 4 (A_26940): the server's transcript hash sealed under K2_s2c_key_confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message4 {
    /// `AEAD_ct_key_confirmation`.
    pub key_confirmation: Vec<u8>,
}

impl Message4 {
    /// Decodes message 4.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn decode(data: &[u8]) -> Result<Message4, Error> {
        let mut map = message(data, Message::M4, &[MESSAGE_TYPE, KEY_CONFIRMATION], "M4")?;
        Ok(Message4 {
            key_confirmation: map
                .bytes(KEY_CONFIRMATION)
                .map_err(Error::decode(Message::M4))?
                .to_vec(),
        })
    }

    #[cfg(any(test, feature = "test-util"))]
    /// The message's CBOR.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.map(2)
            .text(MESSAGE_TYPE)
            .text("M4")
            .text(KEY_CONFIRMATION)
            .bytes(&self.key_confirmation);
        w.finish()
    }
}

/// The signed public keys (A_26921): the CBOR of [`PublicKeys`], its ES256 signature, and
/// what names the signer's certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPublicKeys {
    /// `signed_pub_keys`, the CBOR the signature covers, as received.
    pub signed_pub_keys: Vec<u8>,
    /// `signature-ES256`: `r ‖ s` by the specification; ngx_pep writes DER (doc-9 R5).
    pub signature: Vec<u8>,
    /// `cert_hash`, the SHA-256 of the signer's certificate.
    pub cert_hash: [u8; 32],
    /// `cdv`, the CertData version, from 1.
    pub cdv: u64,
    /// `ocsp_response`, DER; a `null` counts as absent.
    pub ocsp_response: Option<Vec<u8>>,
}

const SIGNED_KEYS: [&str; 5] = [
    "signed_pub_keys",
    "signature-ES256",
    "cert_hash",
    "cdv",
    "ocsp_response",
];

impl SignedPublicKeys {
    /// Decodes the signed public keys.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn decode(data: &[u8]) -> Result<SignedPublicKeys, Error> {
        let decode = Error::decode(Message::SignedKeys);
        let value = cbor::decode(data).map_err(&decode)?;
        let mut map = Object::new(value, &SIGNED_KEYS, Unknown::Refuse).map_err(&decode)?;
        Ok(SignedPublicKeys {
            signed_pub_keys: map.bytes("signed_pub_keys").map_err(&decode)?.to_vec(),
            signature: map.bytes("signature-ES256").map_err(&decode)?.to_vec(),
            cert_hash: map.fixed("cert_hash").map_err(&decode)?,
            cdv: map.uint("cdv").map_err(&decode)?,
            ocsp_response: map
                .nullable_bytes("ocsp_response")
                .map_err(&decode)?
                .map(<[u8]>::to_vec),
        })
    }

    #[cfg(any(test, feature = "test-util"))]
    /// The CBOR; a missing OCSP response is written as `null`, as libasl does.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.map(5)
            .text("signed_pub_keys")
            .bytes(&self.signed_pub_keys)
            .text("signature-ES256")
            .bytes(&self.signature)
            .text("cert_hash")
            .bytes(&self.cert_hash)
            .text("cdv")
            .uint(self.cdv)
            .text("ocsp_response");
        match &self.ocsp_response {
            Some(der) => w.bytes(der),
            None => w.null(),
        };
        w.finish()
    }
}

/// The server's semi-static public keys (A_26921), inside the signed public keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeys {
    /// `ECDH_PK`.
    pub ecdh_pk: EcdhPoint,
    /// `ML-KEM-768_PK`.
    pub mlkem_pk: Box<[u8; MLKEM768_KEY_LEN]>,
    /// `iat`, seconds since the epoch.
    pub iat: u64,
    /// `exp`, seconds since the epoch: the keys are not used from then on.
    pub exp: u64,
    /// `comment`, free text of the server.
    pub comment: String,
}

impl PublicKeys {
    /// Decodes the public keys; attributes it does not know are ignored, as A_26921 asks of
    /// a client.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn decode(data: &[u8]) -> Result<PublicKeys, Error> {
        let decode = Error::decode(Message::Keys);
        let value = cbor::decode(data).map_err(&decode)?;
        let mut map = Object::new(
            value,
            &[ECDH_PK, MLKEM_PK, "iat", "exp", "comment"],
            Unknown::Ignore,
        )
        .map_err(&decode)?;
        Ok(PublicKeys {
            ecdh_pk: EcdhPoint::decode(map.required(ECDH_PK).map_err(&decode)?).map_err(&decode)?,
            mlkem_pk: mlkem(&mut map, MLKEM_PK).map_err(&decode)?,
            iat: map.uint("iat").map_err(&decode)?,
            exp: map.uint("exp").map_err(&decode)?,
            comment: map.text("comment").map_err(&decode)?.to_owned(),
        })
    }

    #[cfg(any(test, feature = "test-util"))]
    /// The CBOR.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.map(5).text(ECDH_PK);
        self.ecdh_pk.encode(&mut w);
        w.text(MLKEM_PK)
            .bytes(&self.mlkem_pk[..])
            .text("iat")
            .uint(self.iat)
            .text("exp")
            .uint(self.exp)
            .text("comment")
            .text(&self.comment);
        w.finish()
    }
}

/// The CertData (A_26922): the signer's certificate, its CA and the cross-certificates from
/// GEM.RCA7 on, DER each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertData {
    /// `cert`.
    pub cert: Vec<u8>,
    /// `ca`.
    pub ca: Vec<u8>,
    /// `rca_chain`.
    pub rca_chain: Vec<Vec<u8>>,
}

impl CertData {
    /// Decodes a CertData.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn decode(data: &[u8]) -> Result<CertData, Error> {
        let decode = Error::decode(Message::CertData);
        let value = cbor::decode(data).map_err(&decode)?;
        let mut map =
            Object::new(value, &["cert", "ca", "rca_chain"], Unknown::Refuse).map_err(&decode)?;
        let cert = map.bytes("cert").map_err(&decode)?.to_vec();
        let ca = map.bytes("ca").map_err(&decode)?.to_vec();
        let rca_chain = map
            .array("rca_chain")
            .map_err(&decode)?
            .into_iter()
            .map(|item| match item {
                Value::Bytes(der) => Ok(der.to_vec()),
                _ => Err(Error::Decode {
                    message: Message::CertData,
                    reason: DecodeError::WrongType("rca_chain"),
                }),
            })
            .collect::<Result<_, _>>()?;
        Ok(CertData {
            cert,
            ca,
            rca_chain,
        })
    }

    #[cfg(any(test, feature = "test-util"))]
    /// The CBOR.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.map(3)
            .text("cert")
            .bytes(&self.cert)
            .text("ca")
            .bytes(&self.ca)
            .text("rca_chain")
            .array(self.rca_chain.len());
        for der in &self.rca_chain {
            w.bytes(der);
        }
        w.finish()
    }
}

/// An error message of the server (A_26924); pairs it does not know are ignored, as the
/// requirement lets a server add its own.
#[derive(Clone, PartialEq, Eq)]
pub struct ErrorMessage {
    /// `ErrorCode`.
    pub code: u64,
    /// `ErrorMessage`, the peer's text.
    pub message: String,
}

impl core::fmt::Debug for ErrorMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ErrorMessage")
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

impl ErrorMessage {
    /// Decodes an error message.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`].
    pub fn decode(data: &[u8]) -> Result<ErrorMessage, Error> {
        let decode = Error::decode(Message::Error);
        let value = cbor::decode(data).map_err(&decode)?;
        let mut map = Object::new(
            value,
            &[MESSAGE_TYPE, "ErrorCode", "ErrorMessage"],
            Unknown::Ignore,
        )
        .map_err(&decode)?;
        if map.text(MESSAGE_TYPE).map_err(&decode)? != "Error" {
            return Err(Error::Decode {
                message: Message::Error,
                reason: DecodeError::WrongValue(MESSAGE_TYPE),
            });
        }
        Ok(ErrorMessage {
            code: map.uint("ErrorCode").map_err(&decode)?,
            message: map.text("ErrorMessage").map_err(&decode)?.to_owned(),
        })
    }

    #[cfg(any(test, feature = "test-util"))]
    /// The CBOR.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.map(3)
            .text(MESSAGE_TYPE)
            .text("Error")
            .text("ErrorCode")
            .uint(self.code)
            .text("ErrorMessage")
            .text(&self.message);
        w.finish()
    }
}

/// The server's answer with a status other than 200, as the error it carries (A_26925): a
/// body that is no error message gives the status alone.
pub fn peer_error(status: u16, body: &[u8]) -> Error {
    match ErrorMessage::decode(body) {
        Ok(message) => Error::Peer(crate::error::PeerError::new(
            status,
            message.code,
            message.message,
        )),
        Err(_) => Error::Peer(crate::error::PeerError::new(status, 0, String::new())),
    }
}
