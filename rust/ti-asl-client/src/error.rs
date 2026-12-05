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

//! The crate's errors. None quotes a value the peer sent (doc-9 R10): an error names the
//! message and field at most, and the server's error text is kept apart from `Display`.

use core::fmt;

/// The error codes of gemSpec_Krypt A_26924, the table a ZETA/ASL server answers with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// 1, 400 "Decoding Error".
    DecodingError,
    /// 2, 400 "Missing Parameters".
    MissingParameters,
    /// 3, 403 "GCM returns FAIL".
    GcmFail,
    /// 4, 403 "PU/nonPU Failure".
    PuNonPuFailure,
    /// 5, 403 "Transscript Error".
    TranscriptError,
    /// 6, 400 "bad format: extended ciphertext".
    BadFormat,
    /// 7, 403 "is not a request".
    NotARequest,
    /// 8, 403 "unknow KeyID".
    UnknownKeyId,
    /// 9, 403 "unknown CID".
    UnknownCid,
}

impl ErrorCode {
    /// The code's number.
    pub const fn number(self) -> u64 {
        match self {
            ErrorCode::DecodingError => 1,
            ErrorCode::MissingParameters => 2,
            ErrorCode::GcmFail => 3,
            ErrorCode::PuNonPuFailure => 4,
            ErrorCode::TranscriptError => 5,
            ErrorCode::BadFormat => 6,
            ErrorCode::NotARequest => 7,
            ErrorCode::UnknownKeyId => 8,
            ErrorCode::UnknownCid => 9,
        }
    }

    /// The HTTP status A_26924 pairs with the code.
    pub const fn status(self) -> u16 {
        match self {
            ErrorCode::DecodingError | ErrorCode::MissingParameters | ErrorCode::BadFormat => 400,
            _ => 403,
        }
    }

    /// The fixed text of the table, as A_26924 writes it.
    pub const fn text(self) -> &'static str {
        match self {
            ErrorCode::DecodingError => "Decoding Error",
            ErrorCode::MissingParameters => "Missing Parameters",
            ErrorCode::GcmFail => "GCM returns FAIL",
            ErrorCode::PuNonPuFailure => "PU/nonPU Failure",
            ErrorCode::TranscriptError => "Transscript Error",
            ErrorCode::BadFormat => "bad format: extended ciphertext",
            ErrorCode::NotARequest => "is not a request",
            ErrorCode::UnknownKeyId => "unknow KeyID",
            ErrorCode::UnknownCid => "unknown CID",
        }
    }

    /// The code of `number`, if the table has it; servers add codes of their own (libasl
    /// 100 to 104), which a client takes as they are.
    pub const fn from_number(number: u64) -> Option<ErrorCode> {
        Some(match number {
            1 => ErrorCode::DecodingError,
            2 => ErrorCode::MissingParameters,
            3 => ErrorCode::GcmFail,
            4 => ErrorCode::PuNonPuFailure,
            5 => ErrorCode::TranscriptError,
            6 => ErrorCode::BadFormat,
            7 => ErrorCode::NotARequest,
            8 => ErrorCode::UnknownKeyId,
            9 => ErrorCode::UnknownCid,
            _ => return None,
        })
    }
}

/// Why a CBOR message did not decode. It names a field at most, never a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// Not well-formed CBOR, or a length beyond the input.
    #[error("CBOR not well-formed")]
    Malformed,
    /// A head longer than its argument needs (RFC 8949 §4.2.1).
    #[error("CBOR head not in its shortest form")]
    NotShortest,
    /// An indefinite-length string, array or map, or a break.
    #[error("CBOR of indefinite length")]
    IndefiniteLength,
    /// A tag.
    #[error("CBOR tag")]
    Tag,
    /// A float, `undefined` or another simple value than `false`, `true` and `null`.
    #[error("CBOR float or simple value")]
    SimpleValue,
    /// Text that is not UTF-8.
    #[error("CBOR text not UTF-8")]
    Utf8,
    /// A map with a key twice.
    #[error("CBOR map with a duplicate key")]
    DuplicateKey,
    /// A key the message does not have, where the message admits none.
    #[error("CBOR map with a key the message does not have")]
    UnknownKey,
    /// Bytes after the message.
    #[error("bytes after the CBOR message")]
    TrailingBytes,
    /// Nested, counted or sized beyond the decoder's bounds.
    #[error("CBOR nested or sized beyond its bound")]
    Limit,
    /// A required field is missing.
    #[error("field {0} missing")]
    MissingKey(&'static str),
    /// A field of another CBOR type than the message has.
    #[error("field {0} of the wrong type")]
    WrongType(&'static str),
    /// A field of fixed length with another length.
    #[error("field {0} of the wrong length")]
    WrongLength(&'static str),
    /// A field whose value the protocol does not allow: another `MessageType`, a `crv`
    /// other than P-256, `ERP` or `ESO` set.
    #[error("field {0} with a value the protocol does not allow")]
    WrongValue(&'static str),
}

/// The messages of ZETA/ASL, for naming where something failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Message {
    /// Message 1.
    M1,
    /// Message 2.
    M2,
    /// Message 3.
    M3,
    /// The inner layer of message 3.
    M3Inner,
    /// Message 4.
    M4,
    /// The signed public keys (A_26921).
    SignedKeys,
    /// The public keys inside them.
    Keys,
    /// The CertData (A_26922).
    CertData,
    /// An error message (A_26924).
    Error,
    /// A record of the channel (A_26927, A_26930).
    Record,
}

impl fmt::Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Message::M1 => "message 1",
            Message::M2 => "message 2",
            Message::M3 => "message 3",
            Message::M3Inner => "the inner layer of message 3",
            Message::M4 => "message 4",
            Message::SignedKeys => "the signed public keys",
            Message::Keys => "the public keys",
            Message::CertData => "the CertData",
            Message::Error => "the error message",
            Message::Record => "the record",
        })
    }
}

/// Which side's ECDH or ML-KEM key a check is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyOf {
    /// The server's ephemeral key in message 2 (`ECDH_ct`).
    ServerEphemeral,
    /// The server's semi-static keys in the signed public keys (A_26921).
    ServerStatic,
}

impl fmt::Display for KeyOf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyOf::ServerEphemeral => "the server's ephemeral",
            KeyOf::ServerStatic => "the server's semi-static",
        })
    }
}

/// What a record of the server failed of A_26931's checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecordDefect {
    /// Shorter than 72 bytes.
    Short,
    /// A version byte other than 2.
    Version,
    /// A PU/nonPU byte other than the channel's.
    Environment,
    /// Not marked as a response.
    NotAResponse,
    /// The counter of another request.
    Counter,
    /// Another key's KeyID.
    KeyId,
}

impl fmt::Display for RecordDefect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RecordDefect::Short => "shorter than 72 bytes",
            RecordDefect::Version => "of another version",
            RecordDefect::Environment => "of another environment (PU/nonPU)",
            RecordDefect::NotAResponse => "not a response",
            RecordDefect::Counter => "the response to another request",
            RecordDefect::KeyId => "under another KeyID",
        })
    }
}

/// An error answer of the server (A_26924): its status, code and text. `Display` shows the
/// status and code; the text is the peer's and only [`PeerError::message`] gives it.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerError {
    status: u16,
    code: u64,
    message: String,
}

impl PeerError {
    pub(crate) fn new(status: u16, code: u64, message: String) -> PeerError {
        PeerError {
            status,
            code,
            message,
        }
    }

    /// The HTTP status of the answer.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// The `ErrorCode` as sent.
    pub fn code(&self) -> u64 {
        self.code
    }

    /// The code of A_26924's table, if it is one of them.
    pub fn error_code(&self) -> Option<ErrorCode> {
        ErrorCode::from_number(self.code)
    }

    /// The `ErrorMessage` as sent: the peer's text, not to be logged unchecked.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Debug for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerError")
            .field("status", &self.status)
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the server answered {} with error code {}",
            self.status, self.code
        )
    }
}

/// Why the client stopped.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A message of the server did not decode.
    #[error("{message}: {reason}")]
    Decode {
        /// The message.
        message: Message,
        /// Why.
        reason: DecodeError,
    },
    /// A_26936: the `ZETA-ASL-CID` header is missing or not a path of at most 200
    /// characters of `A-Za-z0-9-/` that starts with `/`.
    #[error("the ZETA-ASL-CID of message 2 is missing or malformed")]
    Cid,
    /// The ECDH key is not a point of P-256 (A_26938).
    #[error("{0} ECDH key is not a point of P-256")]
    EcdhKey(KeyOf),
    /// The ML-KEM-768 key fails FIPS 203's encapsulation key check (A_26938).
    #[error("{0} ML-KEM-768 key fails the FIPS 203 check")]
    MlKemKey(KeyOf),
    /// A ciphertext of the handshake did not open: AES-GCM returned FAIL, or it is shorter
    /// than an IV and a tag.
    #[error("the AES-GCM ciphertext of {0} does not open")]
    Aead(Message),
    /// A_26941: message 4 confirms another transcript.
    #[error("message 4 confirms another transcript")]
    Transcript,
    /// A_26938: under enforce, a check of the server's signed keys did not hold.
    #[error("the server's signed keys did not verify: {0}")]
    ServerKeys(crate::verify::Check),
    /// A_26931: a record of the server failed a check.
    #[error("the server's record is {0}")]
    Record(RecordDefect),
    /// The server answered with an error (A_26924).
    #[error("{0}")]
    Peer(PeerError),
    /// The counters of the channel are spent: a new handshake is due.
    #[error("the channel's counters are spent")]
    CounterExhausted,
    /// The operating system's random source failed.
    #[error("no randomness from the operating system")]
    Random,
    /// A primitive refused input of the sizes it is always given here; never seen, but an
    /// error rather than a panic.
    #[error("a cryptographic primitive refused its input")]
    Primitive,
    /// doc-9 R13: an inner request whose length the server could not tell.
    #[error("the inner request has no length the server can tell: {0}")]
    Framing(&'static str),
    /// The configuration does not fit its tier: production without enforce, or trust
    /// material ti-pki refuses for the tier.
    #[error("the client's configuration does not fit its tier: {0}")]
    Config(&'static str),
}

impl Error {
    pub(crate) fn decode(message: Message) -> impl Fn(DecodeError) -> Error {
        move |reason| Error::Decode { message, reason }
    }

    /// The code of A_26924 that the same defect in a client's message makes a server
    /// answer, or the code the server sent; `None` where the table has no code for it.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Error::Decode {
                reason: DecodeError::MissingKey(_),
                ..
            } => Some(ErrorCode::MissingParameters),
            Error::Decode { .. } | Error::EcdhKey(_) | Error::MlKemKey(_) => {
                Some(ErrorCode::DecodingError)
            }
            Error::Cid => Some(ErrorCode::UnknownCid),
            Error::Aead(_) => Some(ErrorCode::GcmFail),
            Error::Transcript => Some(ErrorCode::TranscriptError),
            Error::Record(defect) => match defect {
                RecordDefect::Short | RecordDefect::Version | RecordDefect::Counter => {
                    Some(ErrorCode::BadFormat)
                }
                RecordDefect::Environment => Some(ErrorCode::PuNonPuFailure),
                RecordDefect::NotAResponse => Some(ErrorCode::NotARequest),
                RecordDefect::KeyId => Some(ErrorCode::UnknownKeyId),
            },
            Error::Peer(peer) => peer.error_code(),
            Error::ServerKeys(_)
            | Error::CounterExhausted
            | Error::Random
            | Error::Primitive
            | Error::Framing(_)
            | Error::Config(_) => None,
        }
    }
}
