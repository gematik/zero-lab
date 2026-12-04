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

//! OCSP (RFC 6960) as the TI uses it: [`request`] builds the query for a certificate,
//! [`verify_response`] decides what an answer is worth, and [`OcspChecker`] (feature
//! `load`) sends one through a [`Transport`](crate::load::Transport).
//!
//! OCSP-001: a response counts only if
//!
//! - one of its single responses carries the CertID of the certificate asked about
//!   (serial, and issuer name and key hashed with the algorithm the responder chose),
//! - it is signed by an authorized responder (see below),
//! - its certHash extension (gemSpec_PKI; Common PKI) hashes this very certificate, and
//! - it lies within the TUC_PKI_006 time window.
//!
//! # Authorized responders
//!
//! In the sense of RFC 6960 §4.2.2.2 the issuing CA itself
//! ([`ResponderAuthorization::Issuer`]), or a delegate the CA certified directly with
//! `id-kp-OCSPSigning` and that is valid now ([`ResponderAuthorization::Delegate`]).
//!
//! Otherwise, given a trust store, a responder whose certificate the verified TSL lists
//! as an OCSP service ([`ResponderAuthorization::TslListed`]): gemSpec_PKI looks the
//! responder certificate up among the TSL's OCSP services and nowhere else (TUC_PKI_006
//! step 5, "Die OCSP-Responder-Zertifikate sind alle in den TSL-Informationen
//! enthalten"). RFC 6960 option 2 is what A_23142-01 asks of the TSPs for new responder
//! certificates, not a check of the relying party, and TI TSPs do sign with responders
//! another of their CAs certified (gematik's ehca answers for GEM.SMCB-CA51 with a
//! delegate of GEM.KOMP-CA51). The TSL binds an OCSP service to no CA (its extension is
//! `oid_tsl_placeholder`, gemSpec_TSL TIP1-A_4108), so the listing is the whole
//! authorization: the certificates must be identical, and the responder's own
//! signature chain is not consulted. The [`Validator`](crate::Validator) reports such
//! a responder as an [`ErrorCode::OcspResponderNotRfc6960`] warning.
//!
//! A listed responder must still carry `id-kp-OCSPSigning` and be valid now, as a
//! delegate must: the maintainer's decision (TASK-270), so that a listing never revives a
//! responder certificate past its end. Without a store (the TSL signer's own status, TUC_PKI_001) only RFC 6960 applies.
//!
//! Failures come back with the codes the [`revocation`](crate::revocation) table
//! decides on; a response outside the time window is an
//! [`Unknown`](RevocationStatus::Unknown) result.
//!
//! The CertID in requests is hashed with SHA-1, as RFC 5019 prescribes and TI
//! responders expect (the TSP responders reject SHA-256 CertIDs as malformed). SHA-1
//! only identifies the certificate there; integrity rests on the response signature
//! and the SHA-256 certHash. Responses may use SHA-1 or SHA-2 CertIDs.

use core::time::Duration;

use const_oid::ObjectIdentifier;
use const_oid::db::rfc5280::ID_KP_OCSP_SIGNING;
use const_oid::db::rfc5912::{ID_SHA_1, ID_SHA_256, ID_SHA_384, ID_SHA_512};
use const_oid::db::rfc6960::ID_PKIX_OCSP_BASIC;
use der::asn1::{AnyRef, BitStringRef, Null, OctetString, OctetStringRef};
use der::{
    Decode, DecodeValue, Encode, EncodeValue, Enumerated, FixedTag, Header, Length, Reader,
    Sequence, Tag, TagNumber, Tagged, Writer,
};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::ext::Extensions;
use x509_cert::ext::pkix::crl::CrlReason;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::AlgorithmIdentifierOwned;

use crate::algorithms::{self, AlgorithmSet};
use crate::error::{ErrorCode, ValidationError};
use crate::revocation::{
    ResponderAuthorization, RevocationChecker, RevocationResult, RevocationStatus,
};
use crate::time::Timestamp;
use crate::{Certificate, TrustStore};

/// The tolerance `t` of GS-A_5215, 37.5 s: under that rule `producedAt` may lie this far
/// in the past or the future, `thisUpdate` this far in the future, `nextUpdate` this far in
/// the past. A response accepted while older than this is reported (`ocsp_response_old`).
pub const DEFAULT_CLOCK_TOLERANCE: Duration = Duration::from_millis(37_500);

/// How old `producedAt` may be under [`TimeRule::GsA5215`] unless the call says otherwise.
pub const DEFAULT_MAX_RESPONSE_AGE: Duration = DEFAULT_CLOCK_TOLERANCE;

/// `D` of A_23225: how old a response may be under [`TimeRule::A23225`], one hour unless
/// an application's specification allows longer.
pub const A_23225_MAX_RESPONSE_AGE: Duration = Duration::from_secs(3600);

/// How far a response may lie in the future under [`TimeRule::A23225`]: five minutes,
/// since not every system in the TI keeps its clock synchronized.
pub const RESPONSE_FUTURE_TOLERANCE: Duration = Duration::from_secs(300);

/// The rule a fetched response's times are judged by. Which one applies is the call's,
/// else the profile's, else GS-A_5215 (spec/pki-path OCSP-006).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TimeRule {
    /// GS-A_5215 (TUC_PKI_006 step 6): `producedAt` at most the maximum response age in the
    /// past and the clock tolerance in the future, `thisUpdate` at most the clock tolerance
    /// in the future, `nextUpdate` at most the clock tolerance in the past.
    #[default]
    GsA5215,
    /// A_23225, for a nonQES certificate's responses: `producedAt` at most the maximum
    /// response age (`D`) in the past and [`RESPONSE_FUTURE_TOLERANCE`] in the future;
    /// `thisUpdate` and `nextUpdate` are not read.
    A23225,
}

impl TimeRule {
    /// How old `producedAt` may be unless the call says otherwise.
    #[must_use]
    pub const fn default_max_age(self) -> Duration {
        match self {
            TimeRule::GsA5215 => DEFAULT_MAX_RESPONSE_AGE,
            TimeRule::A23225 => A_23225_MAX_RESPONSE_AGE,
        }
    }

    /// The requirement's name, as reasons and reports give it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            TimeRule::GsA5215 => "GS-A_5215",
            TimeRule::A23225 => "A_23225",
        }
    }
}

/// How often `OcspChecker` repeats a query after an OCSP status error: a transport
/// failure or an answer other than `successful` (A_30044 (4), A_30046 (3) of C_12791).
pub const OCSP_STATUS_RETRIES: u32 = 3;

/// How long `OcspChecker` leaves a responder alone once the query and all its
/// repetitions failed (A_30044 (4), A_30046 (3) of C_12791).
pub const OCSP_STATUS_PAUSE: Duration = Duration::from_secs(300);

/// How long `OcspChecker` reuses a `good` or `revoked` result, at most until the
/// response's `nextUpdate` (A_30046 (6) of C_12791, after A_23225: one hour by default).
pub const OCSP_CACHE_TTL: Duration = Duration::from_secs(3600);

/// `Content-Type` of an OCSP request.
pub const CONTENT_TYPE_REQUEST: &str = "application/ocsp-request";

/// `Content-Type` of an OCSP response.
pub const CONTENT_TYPE_RESPONSE: &str = "application/ocsp-response";

/// id-isismtt-at-certHash (Common PKI Part 4), the single-response extension
/// gemSpec_PKI requires from TI responders: the hash of the whole certificate the
/// status is about, so a response cannot be re-purposed for another certificate with
/// the same serial.
pub const CERT_HASH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.8.3.13");

/// What [`verify_response`] checks against.
#[derive(Clone, Copy, Debug)]
pub struct ResponseCheck<'a> {
    /// The instant the time window is anchored at.
    pub now: Timestamp,
    /// The rule the times are judged by; a stapled response has its own.
    pub rule: TimeRule,
    /// How old `producedAt` may be: [`TimeRule::default_max_age`] unless the call says
    /// otherwise.
    pub max_response_age: Duration,
    /// The skew allowed between the responder's clock and ours.
    pub clock_tolerance: Duration,
    /// Accept a response without the certHash extension. A certHash that is present is
    /// checked regardless.
    pub allow_missing_cert_hash: bool,
    /// The algorithms the response signature and a delegate's certificate may use.
    pub algorithms: &'a AlgorithmSet,
    /// The trust store whose verified TSL may authorize a responder by listing it as an
    /// OCSP service (TUC_PKI_006 step 5). Without it, only RFC 6960 authorization applies.
    pub store: Option<&'a TrustStore>,
    /// The response came with the object being checked (embedded in a signature, sent
    /// in an ASL handshake): it must be valid at `now`, the reference time
    /// (`thisUpdate` ≤ `now` ≤ `nextUpdate`), without tolerance or maximum age, and an
    /// eGK certificate needs no certHash (A_30046 (7) of C_12791).
    pub stapled: bool,
}

impl<'a> ResponseCheck<'a> {
    /// The strict check at `now`: GS-A_5215, certHash required.
    pub fn new(now: Timestamp, algorithms: &'a AlgorithmSet) -> Self {
        ResponseCheck {
            now,
            rule: TimeRule::GsA5215,
            max_response_age: DEFAULT_MAX_RESPONSE_AGE,
            clock_tolerance: DEFAULT_CLOCK_TOLERANCE,
            allow_missing_cert_hash: false,
            algorithms,
            store: None,
            stapled: false,
        }
    }

    /// The check of a response supplied with the object, at the `reference` time.
    pub fn stapled(reference: Timestamp, algorithms: &'a AlgorithmSet) -> Self {
        ResponseCheck {
            stapled: true,
            ..ResponseCheck::new(reference, algorithms)
        }
    }
}

/// OCSP-003: the DER `OCSPRequest` for `cert`, issued by `issuer`: one request with a SHA-1
/// CertID, unsigned and without nonce (TI responders sign on demand, so a response
/// cannot be older than the time window allows).
///
/// # Panics
///
/// Never: a parsed certificate's serial number and the digests always encode.
pub fn request(cert: &Certificate, issuer: &Certificate) -> Vec<u8> {
    let request = OcspRequest {
        tbs_request: TbsRequest {
            request_list: vec![Request {
                req_cert: CertId {
                    hash_algorithm: AlgorithmIdentifierOwned {
                        oid: ID_SHA_1,
                        parameters: Some(Null.into()),
                    },
                    issuer_name_hash: octets(Sha1::digest(issuer.subject_der()).to_vec()),
                    issuer_key_hash: octets(Sha1::digest(issuer.public_key()).to_vec()),
                    serial_number: SerialNumber::new(cert.serial())
                        .expect("a parsed certificate's serial re-encodes"),
                },
            }],
        },
    };
    request.to_der().expect("an OCSP request encodes")
}

fn octets(bytes: Vec<u8>) -> OctetString {
    OctetString::new(bytes).expect("a digest fits an OCTET STRING")
}

/// Decides what the DER OCSP response `der` says about `cert`, issued by `issuer`.
/// The result's `responder_url` is left empty for the caller to fill in.
///
/// # Errors
///
/// [`ErrorCode::OcspUnavailable`] if the bytes are not an OCSP response or the
/// responder did not answer successfully (`tryLater`, say);
/// [`ErrorCode::OcspResponseInvalid`] if no single response is about `cert`, the
/// signature or the certHash does not verify; [`ErrorCode::OcspResponderUntrusted`] if
/// the signer is not an authorized responder for `issuer`. The subject is `cert`'s
/// common name.
pub fn verify_response(
    der: &[u8],
    cert: &Certificate,
    issuer: &Certificate,
    check: &ResponseCheck<'_>,
) -> Result<RevocationResult, ValidationError> {
    verify(der, cert, issuer, check).map_err(|e| e.with_subject(cert.subject_cn()))
}

fn verify(
    der: &[u8],
    cert: &Certificate,
    issuer: &Certificate,
    check: &ResponseCheck<'_>,
) -> Result<RevocationResult, ValidationError> {
    let undecodable = |e: der::Error| {
        ValidationError::new(
            ErrorCode::OcspUnavailable,
            "OCSP response could not be decoded",
        )
        .with_cause(e)
    };
    let response = OcspResponse::from_der(der).map_err(undecodable)?;
    if response.response_status != ResponseStatus::Successful {
        return Err(ValidationError::new(
            ErrorCode::OcspUnavailable,
            format!("OCSP responder answered {:?}", response.response_status),
        ));
    }
    let Some(bytes) = response.response_bytes else {
        return Err(ValidationError::new(
            ErrorCode::OcspUnavailable,
            "OCSP response is successful but carries no response",
        ));
    };
    if bytes.response_type != ID_PKIX_OCSP_BASIC {
        return Err(ValidationError::new(
            ErrorCode::OcspUnavailable,
            format!(
                "OCSP response type {} is not id-pkix-ocsp-basic",
                bytes.response_type
            ),
        ));
    }
    let basic = BasicOcspResponse::from_der(bytes.response.as_bytes()).map_err(undecodable)?;
    // OCSP-002: no signature covers these two, so nothing else would notice them changed.
    if basic.signature_algorithm.tag() != Tag::Sequence || basic.signature.as_bytes().is_none() {
        return Err(ValidationError::new(
            ErrorCode::OcspUnavailable,
            "OCSP response could not be decoded: its signature is not as DER has it",
        ));
    }
    let tbs_der = basic.tbs_response_data.to_der().map_err(undecodable)?;
    let data = ResponseData::from_der(&tbs_der).map_err(undecodable)?;

    let single = data
        .responses
        .iter()
        .find(|single| cert_id_matches(&single.cert_id, cert, issuer).is_ok())
        .ok_or_else(|| {
            let reason = data.responses.first().map_or_else(
                || "the response holds no single response".to_owned(),
                |first| cert_id_matches(&first.cert_id, cert, issuer).unwrap_err(),
            );
            invalid(format!(
                "OCSP response does not answer for this certificate: {reason}"
            ))
            .with_defect(ResponseDefect::WrongCertificate)
        })?;

    let embedded = basic
        .certs
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|any| {
            let der = any.to_der().map_err(undecodable)?;
            Certificate::from_der(&der).map_err(|e| {
                ValidationError::new(
                    ErrorCode::OcspUnavailable,
                    "OCSP response embeds an unparsable certificate",
                )
                .with_cause(e)
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let responder = pick_responder(&data.responder_id, &embedded);
    let authorization = match responder {
        Some(responder) => authorize(responder, issuer, check)
            .map_err(|message| ValidationError::new(ErrorCode::OcspResponderUntrusted, message))?,
        None => ResponderAuthorization::Issuer,
    };
    let signer = responder.unwrap_or(issuer);
    verify_signature(signer, &basic, &tbs_der, check.algorithms).map_err(|reason| {
        invalid(format!(
            "OCSP response signature does not verify under {:?}: {reason}",
            signer.subject_cn()
        ))
        .with_defect(ResponseDefect::Signature)
    })?;
    // An "unknown" answer has no certificate to vouch for, so it carries no certHash;
    // its status stands (A_30046 (2)).
    if !matches!(single.cert_status, CertStatus::Unknown(_)) {
        verify_cert_hash(
            single.single_extensions.as_ref(),
            cert,
            check.allow_missing_cert_hash || (check.stapled && is_egk(cert)),
        )
        .map_err(|(defect, message)| invalid(message).with_defect(defect))?;
    }

    let mut result = RevocationResult::unknown(check.now, "");
    result.produced_at = Some(data.produced_at.0);
    result.this_update = Some(single.this_update.0);
    result.next_update = single.next_update.map(|t| t.0);
    result.responder = responder.cloned();
    result.authorization = Some(authorization);
    signer.subject_cn().clone_into(&mut result.responder_name);
    der.clone_into(&mut result.raw_response);
    Ok(with_status(result, &single.cert_status, check))
}

/// Fills in what the response says, unless it lies outside the time window, which
/// makes it [`Unknown`](RevocationStatus::Unknown).
fn with_status(
    mut result: RevocationResult,
    status: &CertStatus,
    check: &ResponseCheck<'_>,
) -> RevocationResult {
    if let Some(reason) = outside_window(&result, check) {
        result.reason = reason;
        return result;
    }
    result.aged = !check.stapled
        && result.produced_at.is_some_and(|produced| {
            i128::from(check.now.0) * 1000 - i128::from(produced.0) * 1000
                > i128::try_from(DEFAULT_CLOCK_TOLERANCE.as_millis()).unwrap_or(i128::MAX)
        });
    match status {
        CertStatus::Good(_) => result.status = RevocationStatus::Good,
        CertStatus::Revoked(info) => {
            result.status = RevocationStatus::Revoked;
            result.revoked_at = Some(info.revocation_time.0);
            info.revocation_reason
                .map_or("unspecified", reason_name)
                .clone_into(&mut result.reason);
        }
        CertStatus::Unknown(_) => UNKNOWN_STATUS.clone_into(&mut result.reason),
    }
    result
}

/// The reason of a result whose responder answered `unknown`, as opposed to one that is
/// unknown because the response lies outside the time window.
pub(crate) const UNKNOWN_STATUS: &str = "OCSP status: unknown";

/// What exactly made [`verify_response`] reject a response as
/// [`ErrorCode::OcspResponseInvalid`], kept on the error for the finer result codes of
/// the TSL signer's status (`spec/tsl-xmldsig` TSLSIG-041, 042).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResponseDefect {
    /// No single response is about the certificate asked about.
    WrongCertificate,
    /// The response signature does not verify.
    Signature,
    /// The certHash extension is missing.
    CertHashMissing,
    /// The certHash does not hash the certificate, or cannot be read.
    CertHashMismatch,
}

impl ValidationError {
    pub(crate) fn with_defect(mut self, defect: ResponseDefect) -> Self {
        self.defect = Some(defect);
        self
    }
}

fn invalid(message: impl Into<String>) -> ValidationError {
    ValidationError::new(ErrorCode::OcspResponseInvalid, message)
}

fn digest(algorithm: &ObjectIdentifier, data: &[u8]) -> Option<Vec<u8>> {
    Some(match *algorithm {
        ID_SHA_1 => Sha1::digest(data).to_vec(),
        ID_SHA_256 => Sha256::digest(data).to_vec(),
        ID_SHA_384 => Sha384::digest(data).to_vec(),
        ID_SHA_512 => Sha512::digest(data).to_vec(),
        _ => return None,
    })
}

/// Whether `id` names `cert` under `issuer`. The key hash covers the subjectPublicKey
/// bits without tag, length or unused-bits octet (RFC 6960 §4.1.1).
fn cert_id_matches(id: &CertId, cert: &Certificate, issuer: &Certificate) -> Result<(), String> {
    let algorithm = id.hash_algorithm.oid;
    if id.serial_number.as_bytes() != cert.serial() {
        return Err("serial number differs".into());
    }
    let name_hash = digest(&algorithm, issuer.subject_der())
        .ok_or_else(|| format!("unsupported CertID hash algorithm {algorithm}"))?;
    if name_hash != id.issuer_name_hash.as_bytes() {
        return Err("issuerNameHash does not match the issuer".into());
    }
    let key_hash = digest(&algorithm, issuer.public_key()).unwrap_or_default();
    if key_hash != id.issuer_key_hash.as_bytes() {
        return Err("issuerKeyHash does not match the issuer's key".into());
    }
    Ok(())
}

/// The embedded certificate the responder ID names, by name or by the SHA-1 hash of its
/// key, else the first one; the authorization and signature checks decide either way.
fn pick_responder<'c>(
    responder_id: &AnyRef<'_>,
    embedded: &'c [Certificate],
) -> Option<&'c Certificate> {
    let by_name = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber(1),
    };
    let by_key = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber(2),
    };
    let value = responder_id.value();
    let named = if responder_id.tag() == by_name {
        embedded.iter().find(|c| c.subject_der() == value)
    } else if responder_id.tag() == by_key {
        let key_hash = <&OctetStringRef>::from_der(value).map(OctetStringRef::as_bytes);
        embedded
            .iter()
            .find(|c| key_hash.is_ok_and(|hash| Sha1::digest(c.public_key()).as_slice() == hash))
    } else {
        None
    };
    named.or_else(|| embedded.first())
}

/// RFC 6960 §4.2.2.2: the issuer itself, or a delegate the issuer signed that carries
/// id-kp-OCSPSigning and is valid now; otherwise a responder the verified TSL lists
/// (TUC_PKI_006 step 5).
fn authorize(
    responder: &Certificate,
    issuer: &Certificate,
    check: &ResponseCheck<'_>,
) -> Result<ResponderAuthorization, String> {
    if responder.subject_der() == issuer.subject_der()
        && responder.public_key() == issuer.public_key()
    {
        return Ok(ResponderAuthorization::Issuer);
    }
    let not_rfc6960 = match rfc6960_delegate(responder, issuer, check) {
        Ok(()) => return Ok(ResponderAuthorization::Delegate),
        Err(reason) => reason,
    };
    let Some(store) = check.store else {
        return Err(format!(
            "{not_rfc6960}, and no trust store is at hand whose TSL could list it"
        ));
    };
    let Some(tsp) = store.listed_responder_tsps(responder).next() else {
        return Err(format!(
            "{not_rfc6960}, and the verified TSL does not list it as an OCSP service"
        ));
    };
    delegate_usable(responder, check)
        .map_err(|reason| format!("{not_rfc6960}; the verified TSL lists it, but it {reason}"))?;
    Ok(ResponderAuthorization::TslListed {
        tsp: tsp.to_owned(),
    })
}

/// Why `responder` is no delegate of `issuer` in the sense of RFC 6960 §4.2.2.2.
fn rfc6960_delegate(
    responder: &Certificate,
    issuer: &Certificate,
    check: &ResponseCheck<'_>,
) -> Result<(), String> {
    let (name, ca) = (responder.subject_cn(), issuer.subject_cn());
    if responder.issuer_der() != issuer.subject_der() {
        return Err(format!(
            "OCSP responder {name:?} was certified by {:?}, but the certificate was issued by \
             {ca:?}; RFC 6960 accepts only the issuing CA or a responder it certified directly",
            responder.issuer_cn()
        ));
    }
    responder
        .verify_signed_by(issuer, check.algorithms)
        .map_err(|e| {
            format!(
                "OCSP responder {name:?} names the issuing CA {ca:?} as its issuer, but its \
                 certificate does not verify under the CA's key: {e}"
            )
        })?;
    delegate_usable(responder, check).map_err(|reason| {
        format!("OCSP responder {name:?}, certified by the issuing CA {ca:?}, {reason}")
    })
}

/// What a delegate and a listed responder must both show: id-kp-OCSPSigning, and validity
/// now within the clock tolerance.
fn delegate_usable(responder: &Certificate, check: &ResponseCheck<'_>) -> Result<(), String> {
    if !responder.ext_key_usage().contains(&ID_KP_OCSP_SIGNING) {
        return Err("lacks id-kp-OCSPSigning".into());
    }
    let skew = check.clock_tolerance.as_secs();
    let valid = responder.is_valid_at(Timestamp(check.now.0.saturating_add(skew)))
        || responder.is_valid_at(Timestamp(check.now.0.saturating_sub(skew)));
    if !valid {
        return Err(format!(
            "is not valid at {} (valid {} to {})",
            check.now,
            responder.not_before(),
            responder.not_after()
        ));
    }
    Ok(())
}

fn verify_signature(
    signer: &Certificate,
    basic: &BasicOcspResponse<'_>,
    tbs_der: &[u8],
    set: &AlgorithmSet,
) -> Result<(), String> {
    let algorithm = algorithms::find(
        set,
        &signer.public_key_alg_id(),
        basic.signature_algorithm.value(),
    )
    .ok_or("no configured algorithm handles the signer's key and signature algorithm")?;
    algorithm
        .verify_signature(signer.public_key(), tbs_der, basic.signature.raw_bytes())
        .map_err(|_| "invalid signature".to_owned())
}

fn verify_cert_hash(
    extensions: Option<&Extensions>,
    cert: &Certificate,
    allow_missing: bool,
) -> Result<(), (ResponseDefect, String)> {
    let mismatch = |message: String| (ResponseDefect::CertHashMismatch, message);
    let Some(extension) = extensions
        .into_iter()
        .flatten()
        .find(|e| e.extn_id == CERT_HASH)
    else {
        return if allow_missing {
            Ok(())
        } else {
            Err((
                ResponseDefect::CertHashMissing,
                "OCSP response carries no certHash extension".into(),
            ))
        };
    };
    let cert_hash = CertHash::from_der(extension.extn_value.as_bytes())
        .map_err(|e| mismatch(format!("OCSP certHash extension is malformed: {e}")))?;
    let algorithm = cert_hash.hash_algorithm.oid;
    let expected = digest(&algorithm, cert.der()).ok_or_else(|| {
        mismatch(format!(
            "OCSP certHash uses unsupported hash algorithm {algorithm}"
        ))
    })?;
    if expected != cert_hash.certificate_hash.as_bytes() {
        return Err(mismatch(
            "OCSP certHash does not match the certificate".into(),
        ));
    }
    Ok(())
}

/// The time window of a response: a stapled one valid at the reference time (A_30046 (7)),
/// otherwise the window of `check.rule` (OCSP-006). `None` inside it.
fn outside_window(result: &RevocationResult, check: &ResponseCheck<'_>) -> Option<String> {
    if check.stapled {
        let this_update = result.this_update?;
        if this_update > check.now {
            return Some(format!(
                "OCSP thisUpdate {this_update} lies after the reference time {}",
                check.now
            ));
        }
        if let Some(next_update) = result.next_update
            && next_update < check.now
        {
            return Some(format!(
                "OCSP nextUpdate {next_update} lies before the reference time {}",
                check.now
            ));
        }
        return None;
    }
    let millis = |t: Timestamp| i128::from(t.0) * 1000;
    let duration = |d: Duration| i128::try_from(d.as_millis()).unwrap_or(i128::MAX);
    let seconds = |ms: i128| ms / 1000;
    let now = millis(check.now);
    let produced = millis(result.produced_at?);
    let max_age = duration(check.max_response_age);
    let (ahead, by) = match check.rule {
        TimeRule::GsA5215 => (duration(check.clock_tolerance), ""),
        TimeRule::A23225 => (duration(RESPONSE_FUTURE_TOLERANCE), " by A_23225"),
    };
    if now - produced > max_age {
        return Some(format!(
            "OCSP response is {} s old, more than the {} s allowed{by}",
            seconds(now - produced),
            seconds(max_age)
        ));
    }
    if produced - now > ahead {
        return Some(format!(
            "OCSP producedAt lies {} s in the future{by}",
            seconds(produced - now)
        ));
    }
    if check.rule == TimeRule::A23225 {
        // A_23225 4.: the consistency check of TUC_PKI_006 step 6 is not done.
        return None;
    }
    let skew = duration(check.clock_tolerance);
    let this_update = millis(result.this_update?);
    if this_update - now > skew {
        return Some(format!(
            "OCSP thisUpdate lies {} s in the future",
            seconds(this_update - now)
        ));
    }
    if let Some(next_update) = result.next_update.map(millis)
        && now - next_update > skew
    {
        return Some(format!(
            "OCSP nextUpdate passed {} s ago",
            seconds(now - next_update)
        ));
    }
    None
}

/// An eGK certificate: of a `C.CH.*` type, or untyped with the Versicherter role.
fn is_egk(cert: &Certificate) -> bool {
    use crate::cert_type::{CertificateType as T, detect_certificate_type};
    matches!(
        detect_certificate_type(cert),
        Some(T::ChQes | T::ChSig | T::ChEnc | T::ChEncv | T::ChAut | T::ChAutn)
    ) || cert
        .admission()
        .ok()
        .flatten()
        .is_some_and(|a| a.profession_oids.contains(&crate::oid::PROF_VERSICHERTER))
}

/// Whether `der` is an OCSP response with a single response about `cert`.
fn answers_for(der: &[u8], cert: &Certificate, issuer: &Certificate) -> bool {
    let answers = || -> Option<bool> {
        let response = OcspResponse::from_der(der).ok()?;
        let bytes = response.response_bytes?;
        let basic = BasicOcspResponse::from_der(bytes.response.as_bytes()).ok()?;
        let tbs = basic.tbs_response_data.to_der().ok()?;
        let data = ResponseData::from_der(&tbs).ok()?;
        Some(
            data.responses
                .iter()
                .any(|single| cert_id_matches(&single.cert_id, cert, issuer).is_ok()),
        )
    };
    answers().unwrap_or(false)
}

/// Answers revocation questions from OCSP responses supplied with the object being
/// checked (embedded in a signature, sent in an ASL handshake) instead of asking a
/// responder: the one about the certificate is verified at the reference time as
/// [`ResponseCheck::stapled`] describes (A_30046 (7) of C_12791). A certificate none of
/// them answers for is [`Unknown`](RevocationStatus::Unknown).
#[derive(Clone, Debug)]
pub struct StapledOcsp {
    responses: Vec<Vec<u8>>,
    reference: Timestamp,
    algorithms: std::borrow::Cow<'static, AlgorithmSet>,
}

impl StapledOcsp {
    /// Checks against `responses` at `reference`, verifying signatures with
    /// `algorithms` (usually the configuration's).
    pub fn new(
        responses: impl IntoIterator<Item = Vec<u8>>,
        reference: Timestamp,
        algorithms: std::borrow::Cow<'static, AlgorithmSet>,
    ) -> Self {
        StapledOcsp {
            responses: responses.into_iter().collect(),
            reference,
            algorithms,
        }
    }
}

impl RevocationChecker for StapledOcsp {
    async fn check(
        &self,
        cert: &Certificate,
        issuer: &Certificate,
        store: &TrustStore,
    ) -> Result<RevocationResult, ValidationError> {
        let check = ResponseCheck {
            store: Some(store),
            ..ResponseCheck::stapled(self.reference, &self.algorithms)
        };
        match self
            .responses
            .iter()
            .find(|der| answers_for(der, cert, issuer))
        {
            Some(der) => verify_response(der, cert, issuer, &check),
            None => Ok(RevocationResult::unknown(
                self.reference,
                "no supplied OCSP response answers for this certificate",
            )),
        }
    }
}

fn reason_name(reason: CrlReason) -> &'static str {
    match reason {
        CrlReason::Unspecified => "unspecified",
        CrlReason::KeyCompromise => "keyCompromise",
        CrlReason::CaCompromise => "cACompromise",
        CrlReason::AffiliationChanged => "affiliationChanged",
        CrlReason::Superseded => "superseded",
        CrlReason::CessationOfOperation => "cessationOfOperation",
        CrlReason::CertificateHold => "certificateHold",
        CrlReason::RemoveFromCRL => "removeFromCRL",
        CrlReason::PrivilegeWithdrawn => "privilegeWithdrawn",
        CrlReason::AaCompromise => "aACompromise",
    }
}

#[cfg(feature = "load")]
pub use checker::{NoStore, OcspChecker};

#[cfg(feature = "load")]
mod checker {
    use std::borrow::Cow;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, PoisonError};

    use der::Decode as _;

    use super::{
        CONTENT_TYPE_REQUEST, CONTENT_TYPE_RESPONSE, OCSP_CACHE_TTL, OCSP_STATUS_PAUSE,
        OCSP_STATUS_RETRIES, OcspResponse, ResponseCheck, ResponseStatus, TimeRule, request,
        verify_response,
    };
    use crate::algorithms::AlgorithmSet;
    use crate::error::{ErrorCode, ValidationError};
    use crate::load::{CacheEntry, CacheError, CacheStore, Meta, PostRequest, Source, Transport};
    use crate::revocation::{RevocationChecker, RevocationResult, RevocationStatus};
    use crate::time::Timestamp;
    use crate::{Certificate, TrustConfig, TrustStore};

    /// Results with the instant they expire, keyed by the DER request: its CertID names
    /// the certificate and its issuer.
    type ResultCache = HashMap<Vec<u8>, (RevocationResult, Timestamp)>;

    /// Queries a certificate's OCSP responder through a [`Transport`] and verifies the
    /// answer with [`verify_response`](super::verify_response). The transport owns
    /// timeouts and proxies. OCSP-005: an OCSP status error (the transport failed, or the
    /// responder answered `tryLater`, `internalError` and the like) is repeated up to
    /// [`OCSP_STATUS_RETRIES`] times; after that the responder rests for
    /// [`OCSP_STATUS_PAUSE`], shared by the checker's clones.
    ///
    /// `good` and `revoked` results are reused for [`OCSP_CACHE_TTL`], at most until the
    /// response's `nextUpdate`; the cache is shared by the clones too. An `unknown` result
    /// or an error is never cached.
    ///
    /// [`with_store`](Self::with_store) also keeps them in a [`CacheStore`], so separate
    /// processes share them. The store holds the DER response, not the verdict: what is
    /// read back is verified again (signature, responder, certificate binding) as of the
    /// instant it was fetched, so a store that is written to by others can withhold a
    /// response but not forge one.
    #[derive(Clone, Debug)]
    pub struct OcspChecker<T, N, S = NoStore> {
        transport: T,
        now: N,
        algorithms: Cow<'static, AlgorithmSet>,
        clock_tolerance: core::time::Duration,
        time_rule: Option<TimeRule>,
        max_response_age: Option<core::time::Duration>,
        allow_missing_cert_hash: bool,
        responder_url: Option<String>,
        resting: Arc<Mutex<HashMap<String, Timestamp>>>,
        cache_ttl: core::time::Duration,
        cache: Arc<Mutex<ResultCache>>,
        store: S,
    }

    /// The store of a checker that keeps results in memory only.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct NoStore;

    impl CacheStore for NoStore {
        async fn get(&self, _: &str) -> Result<Option<CacheEntry>, CacheError> {
            Ok(None)
        }

        async fn put(&self, _: &str, _: &CacheEntry) -> Result<(), CacheError> {
            Ok(())
        }
    }

    /// The store key of a request: its CertID names the certificate and its issuer.
    pub(super) fn store_key(request: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let hash = Sha256::digest(request);
        let mut key = String::from("ti-pki/v1/ocsp/");
        for byte in hash {
            key.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
            key.push(char::from(b"0123456789abcdef"[usize::from(byte & 0xf)]));
        }
        key
    }

    impl<T: Transport, N: Fn() -> Timestamp> OcspChecker<T, N> {
        /// A strict checker with `config`'s algorithms and clock skew, asking the
        /// responder named in each certificate's authority information access.
        pub fn new(config: &TrustConfig, transport: T, now: N) -> Self {
            OcspChecker {
                transport,
                now,
                algorithms: config.algorithms.clone(),
                clock_tolerance: config.max_clock_skew,
                time_rule: None,
                max_response_age: None,
                allow_missing_cert_hash: false,
                responder_url: None,
                resting: Arc::default(),
                cache_ttl: OCSP_CACHE_TTL,
                cache: Arc::default(),
                store: NoStore,
            }
        }
    }

    impl<T: Transport, N: Fn() -> Timestamp, S: CacheStore> OcspChecker<T, N, S> {
        /// Keeps `good` and `revoked` responses in `store` too, under the same bounds as
        /// in memory, and asks it before the responder. A store that fails is passed
        /// over: the responder answers instead.
        pub fn with_store<S2: CacheStore>(self, store: S2) -> OcspChecker<T, N, S2> {
            OcspChecker {
                transport: self.transport,
                now: self.now,
                algorithms: self.algorithms,
                clock_tolerance: self.clock_tolerance,
                time_rule: self.time_rule,
                max_response_age: self.max_response_age,
                allow_missing_cert_hash: self.allow_missing_cert_hash,
                responder_url: self.responder_url,
                resting: self.resting,
                cache_ttl: self.cache_ttl,
                cache: self.cache,
                store,
            }
        }

        /// Reuses `good` and `revoked` results for `ttl` instead of [`OCSP_CACHE_TTL`];
        /// zero turns the cache off.
        #[must_use]
        pub fn with_cache_ttl(mut self, ttl: core::time::Duration) -> Self {
            self.cache_ttl = ttl;
            self
        }

        /// Sends every request to `url` instead of the certificate's own responder,
        /// e.g. a relay where the TI responders are not reachable directly.
        #[must_use]
        pub fn with_responder_url(mut self, url: impl Into<String>) -> Self {
            self.responder_url = Some(url.into());
            self
        }

        /// Judges every response by `rule`, whatever the profile says (OCSP-006).
        #[must_use]
        pub fn with_time_rule(mut self, rule: TimeRule) -> Self {
            self.time_rule = Some(rule);
            self
        }

        /// Accepts responses up to `age` old under whichever rule applies, instead of its
        /// [`TimeRule::default_max_age`].
        #[must_use]
        pub fn with_max_response_age(mut self, age: core::time::Duration) -> Self {
            self.max_response_age = Some(age);
            self
        }

        /// The rule and the maximum age a response is judged by: the call's, else the
        /// profile's, else GS-A_5215 (OCSP-006).
        fn window(&self, profile: Option<TimeRule>) -> (TimeRule, core::time::Duration) {
            let rule = self.time_rule.or(profile).unwrap_or_default();
            (
                rule,
                self.max_response_age.unwrap_or(rule.default_max_age()),
            )
        }

        /// Accepts responses without the certHash extension, for responders outside
        /// the TI.
        #[must_use]
        pub fn allowing_missing_cert_hash(mut self) -> Self {
            self.allow_missing_cert_hash = true;
            self
        }

        fn cached(&self, key: &[u8], now: Timestamp) -> Option<RevocationResult> {
            let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            match cache.get(key) {
                Some((result, until)) if *until > now => Some(RevocationResult {
                    from_cache: true,
                    ..result.clone()
                }),
                Some(_) => {
                    cache.remove(key);
                    None
                }
                None => None,
            }
        }

        /// Until when `result`, obtained at `now`, may be reused; `None` if not at all.
        /// How long `result` is reused: the cache's time to live, at most to nextUpdate, and
        /// under A_23225, which bounds a cached response as it does a fetched one, at most
        /// until producedAt plus the maximum age (OCSP-005, OCSP-006).
        fn reusable_until(
            &self,
            result: &RevocationResult,
            now: Timestamp,
            (rule, max_response_age): (TimeRule, core::time::Duration),
        ) -> Option<Timestamp> {
            if self.cache_ttl.is_zero()
                || !matches!(
                    result.status,
                    RevocationStatus::Good | RevocationStatus::Revoked
                )
            {
                return None;
            }
            let ttl_end = Timestamp(now.0 + self.cache_ttl.as_secs());
            let mut until = result.next_update.map_or(ttl_end, |next| next.min(ttl_end));
            if rule == TimeRule::A23225
                && let Some(produced) = result.produced_at
            {
                until = until.min(Timestamp(
                    produced.0.saturating_add(max_response_age.as_secs()),
                ));
            }
            (until > now).then_some(until)
        }

        fn remember(&self, key: Vec<u8>, result: &RevocationResult, until: Timestamp) {
            self.cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key, (result.clone(), until));
        }

        /// A response from the store, verified again as of when it was fetched, if it is
        /// still within its bounds and still `good` or `revoked`.
        async fn stored(
            &self,
            request: &[u8],
            cert: &Certificate,
            issuer: &Certificate,
            store: &TrustStore,
            now: Timestamp,
            (rule, max_response_age): (TimeRule, core::time::Duration),
        ) -> Option<(RevocationResult, Timestamp)> {
            let entry = self.store.get(&store_key(request)).await.ok()??;
            let fetched = entry.meta.fetched_at;
            let until = Timestamp(fetched.0.saturating_add(entry.meta.max_age?.as_secs()));
            // A fetch time in the future is a damaged or planted entry.
            if fetched > now || until <= now {
                return None;
            }
            let check = ResponseCheck {
                now: fetched,
                rule,
                max_response_age,
                clock_tolerance: self.clock_tolerance,
                allow_missing_cert_hash: self.allow_missing_cert_hash,
                algorithms: &self.algorithms,
                store: Some(store),
                stapled: false,
            };
            let result = verify_response(&entry.body, cert, issuer, &check).ok()?;
            // The stored bounds are the writer's; the response's own bound them again.
            let bound = self.reusable_until(&result, fetched, (rule, max_response_age))?;
            (bound > now).then_some((
                RevocationResult {
                    from_cache: true,
                    ..result
                },
                until.min(bound),
            ))
        }

        async fn keep(&self, request: &[u8], response: Vec<u8>, now: Timestamp, until: Timestamp) {
            let mut meta = Meta::new(now, Source::Http);
            meta.max_age = Some(core::time::Duration::from_secs(until.0 - now.0));
            // Best effort: a store that cannot write costs a later request, nothing else.
            let _ = self
                .store
                .put(
                    &store_key(request),
                    &CacheEntry {
                        body: response,
                        meta,
                    },
                )
                .await;
        }

        /// When the responder at `url` may be asked again, if it is resting.
        fn resting_until(&self, url: &str, now: Timestamp) -> Option<Timestamp> {
            let mut resting = self.resting.lock().unwrap_or_else(PoisonError::into_inner);
            match resting.get(url) {
                Some(&until) if until > now => Some(until),
                Some(_) => {
                    resting.remove(url);
                    None
                }
                None => None,
            }
        }

        fn rest(&self, url: &str, until: Timestamp) {
            self.resting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(url.to_owned(), until);
        }

        /// POSTs `body` to `url` until an answer is `successful`, at most
        /// 1 + [`OCSP_STATUS_RETRIES`] times. The error is the last attempt's.
        async fn query(
            &self,
            url: &str,
            body: &[u8],
            cert: &Certificate,
        ) -> Result<Vec<u8>, ValidationError> {
            let mut failure = None;
            for _ in 0..=OCSP_STATUS_RETRIES {
                let posted = self
                    .transport
                    .post(&PostRequest {
                        url,
                        content_type: CONTENT_TYPE_REQUEST,
                        accept: CONTENT_TYPE_RESPONSE,
                        body,
                    })
                    .await;
                failure = Some(match posted {
                    Ok(answer) => match OcspResponse::from_der(&answer) {
                        Ok(r) if r.response_status == ResponseStatus::Successful => {
                            return Ok(answer);
                        }
                        Ok(r) => ValidationError::new(
                            ErrorCode::OcspUnavailable,
                            format!("OCSP responder {url} answered {:?}", r.response_status),
                        ),
                        Err(e) => ValidationError::new(
                            ErrorCode::OcspUnavailable,
                            format!("OCSP responder {url} sent no OCSP response"),
                        )
                        .with_cause(e),
                    },
                    Err(e) => ValidationError::new(
                        ErrorCode::OcspUnavailable,
                        format!("OCSP responder {url} unreachable"),
                    )
                    .with_cause(e),
                });
            }
            let until = Timestamp((self.now)().0 + OCSP_STATUS_PAUSE.as_secs());
            self.rest(url, until);
            let failure = failure.expect("at least one attempt was made");
            Err(ValidationError {
                message: format!(
                    "{} ({} attempts; resting until {until})",
                    failure.message,
                    OCSP_STATUS_RETRIES + 1
                ),
                ..failure
            }
            .with_subject(cert.subject_cn()))
        }
    }

    impl<T: Transport, N: Fn() -> Timestamp, S: CacheStore> RevocationChecker for OcspChecker<T, N, S> {
        async fn check(
            &self,
            cert: &Certificate,
            issuer: &Certificate,
            store: &TrustStore,
        ) -> Result<RevocationResult, ValidationError> {
            self.check_for(cert, issuer, store, None).await
        }

        /// No responder URL is an [`Unknown`](crate::revocation::RevocationStatus::Unknown)
        /// result: no other source could answer for such a certificate either. An OCSP
        /// status error that outlasts the repetitions, and any query while the
        /// responder rests, is [`ErrorCode::OcspUnavailable`].
        async fn check_for(
            &self,
            cert: &Certificate,
            issuer: &Certificate,
            store: &TrustStore,
            profile_rule: Option<TimeRule>,
        ) -> Result<RevocationResult, ValidationError> {
            let window = self.window(profile_rule);
            let Some(url) = self
                .responder_url
                .as_deref()
                .or_else(|| cert.ocsp_urls().first().map(String::as_str))
            else {
                return Ok(RevocationResult::unknown(
                    (self.now)(),
                    "no OCSP responder URL (no authority information access, no override)",
                ));
            };
            let body = request(cert, issuer);
            if let Some(result) = self.cached(&body, (self.now)()) {
                return Ok(result);
            }
            if let Some((mut result, until)) = self
                .stored(&body, cert, issuer, store, (self.now)(), window)
                .await
            {
                url.clone_into(&mut result.responder_url);
                self.remember(body, &result, until);
                return Ok(result);
            }
            if let Some(until) = self.resting_until(url, (self.now)()) {
                return Err(ValidationError::new(
                    ErrorCode::OcspUnavailable,
                    format!("OCSP responder {url} rests until {until} after repeated failures"),
                )
                .with_subject(cert.subject_cn()));
            }
            let response = self.query(url, &body, cert).await?;
            let check = ResponseCheck {
                now: (self.now)(),
                rule: window.0,
                max_response_age: window.1,
                clock_tolerance: self.clock_tolerance,
                allow_missing_cert_hash: self.allow_missing_cert_hash,
                algorithms: &self.algorithms,
                store: Some(store),
                stapled: false,
            };
            let mut result = verify_response(&response, cert, issuer, &check)?;
            url.clone_into(&mut result.responder_url);
            if let Some(until) = self.reusable_until(&result, check.now, window) {
                self.keep(&body, response, check.now, until).await;
                self.remember(body, &result, until);
            }
            Ok(result)
        }
    }
}

// RFC 6960 ASN.1, the subset the TI uses. Raw slices (`AnyRef`) keep the bytes the
// signature covers exactly as received.

#[derive(Sequence)]
struct OcspRequest {
    tbs_request: TbsRequest,
}

#[derive(Sequence)]
struct TbsRequest {
    request_list: Vec<Request>,
}

#[derive(Sequence)]
struct Request {
    req_cert: CertId,
}

#[derive(Clone, Debug, Sequence)]
struct CertId {
    hash_algorithm: AlgorithmIdentifierOwned,
    issuer_name_hash: OctetString,
    issuer_key_hash: OctetString,
    serial_number: SerialNumber,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Enumerated)]
#[repr(u8)]
enum ResponseStatus {
    Successful = 0,
    MalformedRequest = 1,
    InternalError = 2,
    TryLater = 3,
    SigRequired = 5,
    Unauthorized = 6,
}

#[derive(Sequence)]
struct OcspResponse<'a> {
    response_status: ResponseStatus,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    response_bytes: Option<ResponseBytes<'a>>,
}

#[derive(Sequence)]
struct ResponseBytes<'a> {
    response_type: ObjectIdentifier,
    response: &'a OctetStringRef,
}

#[derive(Sequence)]
struct BasicOcspResponse<'a> {
    tbs_response_data: AnyRef<'a>,
    signature_algorithm: AnyRef<'a>,
    signature: BitStringRef<'a>,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    certs: Option<Vec<AnyRef<'a>>>,
}

#[derive(Sequence)]
#[allow(dead_code, reason = "decoded to match the ASN.1 structure, not read")]
struct ResponseData<'a> {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    version: Option<u8>,
    responder_id: AnyRef<'a>,
    produced_at: Time,
    responses: Vec<SingleResponse>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    response_extensions: Option<Extensions>,
}

#[derive(Sequence)]
struct SingleResponse {
    cert_id: CertId,
    cert_status: CertStatus,
    this_update: Time,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    next_update: Option<Time>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    single_extensions: Option<Extensions>,
}

use cert_status::CertStatus;

mod cert_status {
    #![allow(
        clippy::unnested_or_patterns,
        reason = "in the code the Choice derive generates"
    )]

    use der::Choice;
    use der::asn1::Null;

    use super::RevokedInfo;

    #[derive(Choice)]
    pub(super) enum CertStatus {
        #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
        Good(Null),
        #[asn1(context_specific = "1", tag_mode = "IMPLICIT", constructed = "true")]
        Revoked(RevokedInfo),
        #[asn1(context_specific = "2", tag_mode = "IMPLICIT")]
        Unknown(Null),
    }
}

#[derive(Sequence)]
struct RevokedInfo {
    revocation_time: Time,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    revocation_reason: Option<CrlReason>,
}

#[derive(Sequence)]
struct CertHash {
    hash_algorithm: AlgorithmIdentifierOwned,
    certificate_hash: OctetString,
}

/// A GeneralizedTime that, unlike RFC 5280's, may carry fractions of a second, as
/// RFC 6960 allows; they are dropped.
#[derive(Clone, Copy, Debug)]
struct Time(Timestamp);

impl FixedTag for Time {
    const TAG: Tag = Tag::GeneralizedTime;
}

impl<'a> DecodeValue<'a> for Time {
    type Error = der::Error;

    fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> der::Result<Self> {
        let bytes = reader.read_slice(header.length())?;
        parse_generalized_time(bytes)
            .map(Time)
            .ok_or_else(|| reader.error(Tag::GeneralizedTime.value_error()))
    }
}

impl EncodeValue for Time {
    fn value_len(&self) -> der::Result<Length> {
        Length::try_from(15_usize)
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        let rfc3339 = self.0.to_string();
        let digits: String = rfc3339.chars().filter(char::is_ascii_digit).collect();
        writer.write(digits.as_bytes())?;
        writer.write(b"Z")
    }
}

/// `YYYYMMDDHHMMSS[.f+]Z`.
fn parse_generalized_time(bytes: &[u8]) -> Option<Timestamp> {
    // The digits are checked on the bytes before any string is sliced: a multibyte
    // character across byte 14 would make `&s[..14]` panic, and a response is network
    // input (found by the ocsp_response fuzz target).
    if bytes.len() < 15 || !bytes[..14].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let s = core::str::from_utf8(bytes).ok()?;
    let rest = &s[14..];
    let fraction_ok = rest == "Z"
        || rest
            .strip_prefix('.')
            .and_then(|f| f.strip_suffix('Z'))
            .is_some_and(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()));
    if !fraction_ok {
        return None;
    }
    Timestamp::parse_rfc3339(&format!(
        "{}-{}-{}T{}:{}:{}Z",
        &s[0..4],
        &s[4..6],
        &s[6..8],
        &s[8..10],
        &s[10..12],
        &s[12..14]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::tests::{RCA5, SMCB_CA51, fixture};

    #[cfg(feature = "brainpool")]
    macro_rules! response {
        ($name:literal) => {
            include_bytes!(concat!("../tests/pki/ocsp/", $name, ".der")).as_slice()
        };
    }

    fn at(rfc3339: &str) -> Timestamp {
        Timestamp::parse_rfc3339(rfc3339).unwrap()
    }

    /// Found by the `ocsp_response` fuzz target: a multibyte character inside the first
    /// 14 bytes of a GeneralizedTime made the parser slice the string off a character
    /// boundary and panic (TSLDET-020: a response errors, never panics).
    #[test]
    fn generalized_time_with_a_multibyte_character_is_rejected_not_a_panic() {
        // 13 digits, then a two-byte character across byte index 14.
        assert_eq!(
            parse_generalized_time("2026110116474\u{e4}2Z".as_bytes()),
            None
        );
        assert_eq!(
            parse_generalized_time("2026110116\u{e4}742Z".as_bytes()),
            None
        );
        assert_eq!(
            parse_generalized_time("20261101164742\u{e4}".as_bytes()),
            None
        );
        assert_eq!(
            parse_generalized_time(b"20261101164742Z"),
            Some(at("2026-11-01T16:47:42Z"))
        );
    }

    #[test]
    fn generalized_time_with_and_without_fractions() {
        let t = at("2026-09-23T18:44:38Z");
        assert_eq!(parse_generalized_time(b"20260923184438Z"), Some(t));
        assert_eq!(parse_generalized_time(b"20260923184438.123Z"), Some(t));
        for bad in [
            &b"20260923184438"[..],
            b"20260923184438.Z",
            b"2026092318443Z",
            b"20260923184438+0100",
        ] {
            assert_eq!(parse_generalized_time(bad), None, "{bad:?}");
        }
    }

    /// A live answer of the reference environment's root responder for GEM.SMCB-CA51
    /// TEST-ONLY: a delegate of GEM.RCA5 TEST-ONLY with certHash, no nextUpdate.
    #[cfg(feature = "brainpool")]
    #[test]
    fn real_root_responder_answer() {
        let (ca, root) = (fixture(SMCB_CA51), fixture(RCA5));
        let der = include_bytes!("../tests/fixtures/ocsp-smcb-ca51-test-only.der");
        let produced = at("2026-09-23T18:44:38Z");
        let result = verify_response(
            der,
            &ca,
            &root,
            &ResponseCheck::new(produced, algorithms::DEFAULT),
        )
        .unwrap();
        assert_eq!(result.status, RevocationStatus::Good);
        assert_eq!(result.responder_name, "Root-CA5 OCSP-Signer1 TEST-ONLY");
        assert_eq!(result.produced_at, Some(produced));
        assert_eq!(result.next_update, None);

        let late = ResponseCheck::new(Timestamp(produced.0 + 60), algorithms::DEFAULT);
        let stale = verify_response(der, &ca, &root, &late).unwrap();
        assert_eq!(stale.status, RevocationStatus::Unknown);
        assert_eq!(
            stale.reason,
            "OCSP response is 60 s old, more than the 37 s allowed"
        );

        // The same question with the SHA-1 CertID the request builder sends.
        let sha1 = include_bytes!("../tests/fixtures/ocsp-smcb-ca51-test-only-sha1.der");
        let now = ResponseCheck::new(produced, algorithms::DEFAULT);
        let result = verify_response(sha1, &ca, &root, &now).unwrap();
        assert_eq!(result.status, RevocationStatus::Good);
    }

    #[test]
    fn ocsp_003_request_carries_a_sha1_cert_id() {
        let (ca, root) = (fixture(SMCB_CA51), fixture(RCA5));
        let der = request(&ca, &root);
        let request = OcspRequest::from_der(&der).unwrap();
        let id = &request.tbs_request.request_list[0].req_cert;
        assert_eq!(id.hash_algorithm.oid, ID_SHA_1);
        cert_id_matches(id, &ca, &root).unwrap();
        assert_eq!(
            cert_id_matches(id, &fixture(RCA5), &root).unwrap_err(),
            "serial number differs"
        );
    }

    #[cfg(feature = "brainpool")]
    mod openssl {
        use super::*;
        use crate::testing::TestPki;

        fn verify_at(
            der: &[u8],
            cert: &Certificate,
            issuer: &Certificate,
            now: Timestamp,
        ) -> Result<RevocationResult, ValidationError> {
            verify_response(
                der,
                cert,
                issuer,
                &ResponseCheck::new(now, algorithms::DEFAULT),
            )
        }

        fn verify(
            der: &[u8],
            cert: &Certificate,
            issuer: &Certificate,
        ) -> Result<RevocationResult, ValidationError> {
            verify_at(der, cert, issuer, TestPki::NOW)
        }

        #[test]
        fn good_revoked_unknown() {
            let pki = TestPki::new();
            let good = verify(response!("good"), &pki.ee_arzt, &pki.sub_ca_hba).unwrap();
            assert_eq!(good.status, RevocationStatus::Good);
            assert_eq!(good.responder_name, "SubCA-HBA OCSP-Signer TEST-ONLY");
            assert_eq!(good.next_update, Some(at("2026-01-02T00:00:00Z")));
            assert!(good.responder.is_some());

            let revoked = verify(response!("revoked"), &pki.ee_revoked, &pki.sub_ca_hba).unwrap();
            assert_eq!(revoked.status, RevocationStatus::Revoked);
            assert_eq!(revoked.revoked_at, Some(at("2025-12-01T00:00:00Z")));
            assert_eq!(revoked.reason, "keyCompromise");

            let unknown = verify(response!("unknown"), &pki.ee_arzt, &pki.sub_ca_hba).unwrap();
            assert_eq!(unknown.status, RevocationStatus::Unknown);
            assert_eq!(unknown.reason, "OCSP status: unknown");
        }

        /// A_30046 (2): an unknown answer needs no certHash, even where one is required.
        #[test]
        fn a_30046_unknown_without_cert_hash() {
            let pki = TestPki::new();
            let result = verify(
                response!("unknown-no-cert-hash"),
                &pki.ee_arzt,
                &pki.sub_ca_hba,
            )
            .unwrap();
            assert_eq!(result.status, RevocationStatus::Unknown);
            assert_eq!(result.reason, "OCSP status: unknown");
        }

        #[test]
        fn rfc_6960_4_2_2_2_issuer_signed_answer_for_a_sub_ca() {
            let pki = TestPki::new();
            let result = verify(response!("issuer-signed"), &pki.sub_ca_hba, &pki.rca1).unwrap();
            assert_eq!(result.status, RevocationStatus::Good);
            assert_eq!(result.responder_name, "GEM.RCA1 TEST-ONLY");
            assert!(result.responder.is_none());
        }

        #[test]
        fn rfc_6960_4_2_2_2_unauthorized_responders() {
            let pki = TestPki::new();
            for (der, message) in [
                (
                    response!("no-eku"),
                    "OCSP responder \"SubCA-HBA No-EKU-Signer TEST-ONLY\", certified by the \
                     issuing CA \"GEM.SubCA-HBA TEST-ONLY\", lacks id-kp-OCSPSigning, and no \
                     trust store is at hand whose TSL could list it",
                ),
                (
                    response!("foreign-responder"),
                    "OCSP responder \"SubCA-Komp OCSP-Signer TEST-ONLY\" was certified by \
                     \"GEM.SubCA-Komp TEST-ONLY\", but the certificate was issued by \
                     \"GEM.SubCA-HBA TEST-ONLY\"; RFC 6960 accepts only the issuing CA or a \
                     responder it certified directly, and no trust store is at hand whose \
                     TSL could list it",
                ),
                (
                    response!("expired-responder"),
                    "OCSP responder \"SubCA-HBA Expired-Signer TEST-ONLY\", certified by the \
                     issuing CA \"GEM.SubCA-HBA TEST-ONLY\", is not valid at \
                     2026-01-01T00:00:00Z (valid 2024-01-01T00:00:00Z to 2025-12-31T00:00:00Z), \
                     and no trust store is at hand whose TSL could list it",
                ),
            ] {
                let error = verify(der, &pki.ee_arzt, &pki.sub_ca_hba).unwrap_err();
                assert_eq!(error.code, ErrorCode::OcspResponderUntrusted, "{error}");
                assert_eq!(error.message, message);
                assert_eq!(error.subject, "Dr. Arzt TEST-ONLY");
            }
        }

        fn listing(pki: &TestPki, listed: &[&str]) -> TrustStore {
            let responders = listed
                .iter()
                .map(|name| {
                    let pem = std::fs::read(
                        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                            .join(format!("tests/pki/{name}.pem")),
                    )
                    .unwrap();
                    let cert = crate::parse_pem_certificates(&pem).unwrap().remove(0);
                    (cert, "TSP B".to_owned())
                })
                .collect();
            TrustStore::new([pki.rca1.clone(), pki.rca7.clone()])
                .with_intermediates(
                    [&pki.sub_ca_hba, &pki.sub_ca_komp]
                        .into_iter()
                        .map(|ca| crate::tsl::Intermediate {
                            certificate: ca.clone(),
                            provider: "TSP A".to_owned(),
                            revoked_since: None,
                        })
                        .collect(),
                )
                .with_listed_responders(responders)
        }

        fn verify_listed(
            store: &TrustStore,
            now: Timestamp,
            der: &[u8],
            cert: &Certificate,
            issuer: &Certificate,
        ) -> Result<RevocationResult, ValidationError> {
            let check = ResponseCheck {
                store: Some(store),
                ..ResponseCheck::new(now, algorithms::DEFAULT)
            };
            verify_response(der, cert, issuer, &check)
        }

        /// ocsp-signer-komp, certified by GEM.SubCA-Komp, answers for a certificate of
        /// GEM.SubCA-HBA: not RFC 6960, authorized only by its TSL listing (TUC_PKI_006
        /// step 5), whatever TSP the CAs and the responder are listed under.
        #[test]
        fn ocsp_001_a_responder_the_tsl_lists_is_authorized_by_the_listing() {
            let pki = TestPki::new();
            let (ee, hba) = (&pki.ee_arzt, &pki.sub_ca_hba);
            let der = response!("foreign-responder");
            let listed = verify_listed(
                &listing(&pki, &["ocsp-signer-komp"]),
                TestPki::NOW,
                der,
                ee,
                hba,
            )
            .unwrap();
            assert_eq!(listed.status, RevocationStatus::Good);
            assert_eq!(
                listed.authorization,
                Some(ResponderAuthorization::TslListed {
                    tsp: "TSP B".into()
                })
            );
            let error = verify_listed(&listing(&pki, &[]), TestPki::NOW, der, ee, hba).unwrap_err();
            assert_eq!(error.code, ErrorCode::OcspResponderUntrusted);
            assert!(
                error
                    .message
                    .ends_with("and the verified TSL does not list it as an OCSP service"),
                "{error}"
            );
        }

        /// A listing waives neither id-kp-OCSPSigning nor validity now, the maintainer's
        /// decision: an expired or not yet valid listed responder is untrusted.
        #[test]
        fn ocsp_001_a_listed_responder_needs_ocsp_signing_and_validity() {
            let pki = TestPki::new();
            let (ee, hba) = (&pki.ee_arzt, &pki.sub_ca_hba);
            let store = listing(
                &pki,
                &[
                    "ocsp-signer-no-eku",
                    "ocsp-signer-expired",
                    "ocsp-signer-komp",
                ],
            );
            for (der, now, reason) in [
                (response!("no-eku"), TestPki::NOW, "lacks id-kp-OCSPSigning"),
                (
                    response!("expired-responder"),
                    TestPki::NOW,
                    "is not valid at",
                ),
                (
                    response!("foreign-responder"),
                    Timestamp(TestPki::NOW.0 - 90_000),
                    "is not valid at",
                ),
            ] {
                let error = verify_listed(&store, now, der, ee, hba).unwrap_err();
                assert_eq!(error.code, ErrorCode::OcspResponderUntrusted, "{error}");
                assert!(
                    error
                        .message
                        .contains(&format!("the verified TSL lists it, but it {reason}")),
                    "{error}"
                );
            }
        }

        #[test]
        fn rfc_6960_4_2_2_2_authorizations_are_recorded() {
            let pki = TestPki::new();
            let direct = verify(response!("good"), &pki.ee_arzt, &pki.sub_ca_hba).unwrap();
            assert_eq!(direct.authorization, Some(ResponderAuthorization::Delegate));
            let by_ca = verify(response!("issuer-signed"), &pki.sub_ca_hba, &pki.rca1).unwrap();
            assert_eq!(by_ca.authorization, Some(ResponderAuthorization::Issuer));
        }

        #[test]
        fn ocsp_001_response_for_another_certificate() {
            let pki = TestPki::new();
            let error = verify(response!("good"), &pki.ee_revoked, &pki.sub_ca_hba).unwrap_err();
            assert_eq!(error.code, ErrorCode::OcspResponseInvalid);
            assert_eq!(
                error.message,
                "OCSP response does not answer for this certificate: serial number differs"
            );
            let error = verify(response!("good"), &pki.ee_arzt, &pki.sub_ca_komp).unwrap_err();
            assert!(
                error
                    .message
                    .ends_with("issuerNameHash does not match the issuer"),
                "{error}"
            );
        }

        #[test]
        fn ocsp_001_tampered_signature() {
            let pki = TestPki::new();
            let mut der = response!("issuer-signed").to_vec();
            // The last byte is the end of the ECDSA signature's s value.
            *der.last_mut().unwrap() ^= 1;
            let error = verify(&der, &pki.sub_ca_hba, &pki.rca1).unwrap_err();
            assert_eq!(error.code, ErrorCode::OcspResponseInvalid);
            assert_eq!(
                error.message,
                "OCSP response signature does not verify under \"GEM.RCA1 TEST-ONLY\": \
                 invalid signature"
            );
        }

        #[test]
        fn ocsp_001_cert_hash() {
            let pki = TestPki::new();
            let error =
                verify(response!("no-cert-hash"), &pki.ee_arzt, &pki.sub_ca_hba).unwrap_err();
            assert_eq!(error.code, ErrorCode::OcspResponseInvalid);
            assert_eq!(error.message, "OCSP response carries no certHash extension");
            let relaxed = ResponseCheck {
                allow_missing_cert_hash: true,
                ..ResponseCheck::new(TestPki::NOW, algorithms::DEFAULT)
            };
            let result = verify_response(
                response!("no-cert-hash"),
                &pki.ee_arzt,
                &pki.sub_ca_hba,
                &relaxed,
            )
            .unwrap();
            assert_eq!(result.status, RevocationStatus::Good);

            let error = verify_response(
                response!("wrong-cert-hash"),
                &pki.ee_arzt,
                &pki.sub_ca_hba,
                &relaxed,
            )
            .unwrap_err();
            assert_eq!(
                error.message,
                "OCSP certHash does not match the certificate"
            );
        }

        /// A_30046 (7): a supplied response is valid at the reference time, without
        /// tolerance or maximum age.
        #[test]
        fn a_30046_stapled_responses_at_a_reference_time() {
            let pki = TestPki::new();
            let (ee, ca) = (&pki.ee_arzt, &pki.sub_ca_hba);
            let stapled = |reference: Timestamp| {
                verify_response(
                    response!("good"),
                    ee,
                    ca,
                    &ResponseCheck::stapled(reference, algorithms::DEFAULT),
                )
                .unwrap()
            };
            let hours_later = Timestamp(TestPki::NOW.0 + 3 * 3600);
            assert_eq!(stapled(hours_later).status, RevocationStatus::Good);
            assert_eq!(
                verify_at(response!("good"), ee, ca, hours_later)
                    .unwrap()
                    .status,
                RevocationStatus::Unknown,
                "too old for an online answer"
            );
            assert_eq!(
                stapled(Timestamp(TestPki::NOW.0 - 1)).reason,
                "OCSP thisUpdate 2026-01-01T00:00:00Z lies after the reference time \
                 2025-12-31T23:59:59Z"
            );
            assert_eq!(
                stapled(at("2026-01-02T00:00:01Z")).reason,
                "OCSP nextUpdate 2026-01-02T00:00:00Z lies before the reference time \
                 2026-01-02T00:00:01Z"
            );
        }

        /// A_30046 (7): an eGK certificate's supplied response needs no certHash; any
        /// other's does, and online answers always do.
        #[test]
        fn a_30046_stapled_egk_responses_need_no_cert_hash() {
            let pki = TestPki::new();
            let egk = crate::testing::typed("type-ch-aut");
            let stapled = ResponseCheck::stapled(TestPki::NOW, algorithms::DEFAULT);
            let result = verify_response(
                response!("egk-no-cert-hash"),
                &egk,
                &pki.sub_ca_komp,
                &stapled,
            )
            .unwrap();
            assert_eq!(result.status, RevocationStatus::Good);
            let online = verify(response!("egk-no-cert-hash"), &egk, &pki.sub_ca_komp).unwrap_err();
            assert_eq!(
                online.message,
                "OCSP response carries no certHash extension"
            );
            let other = verify_response(
                response!("no-cert-hash"),
                &pki.ee_arzt,
                &pki.sub_ca_hba,
                &stapled,
            )
            .unwrap_err();
            assert_eq!(other.message, "OCSP response carries no certHash extension");
        }

        #[test]
        fn stapled_checker_picks_the_response_about_the_certificate() {
            let pki = TestPki::new();
            let store = TrustStore::new([pki.rca1.clone()]);
            let checker = StapledOcsp::new(
                [
                    response!("egk-no-cert-hash").to_vec(),
                    response!("good").to_vec(),
                ],
                TestPki::NOW,
                algorithms::DEFAULT.into(),
            );
            let check = |cert: &Certificate| {
                futures_lite::future::block_on(checker.check(cert, &pki.sub_ca_hba, &store))
                    .unwrap()
            };
            assert_eq!(check(&pki.ee_arzt).status, RevocationStatus::Good);
            let none = check(&pki.ee_revoked);
            assert_eq!(none.status, RevocationStatus::Unknown);
            assert_eq!(
                none.reason,
                "no supplied OCSP response answers for this certificate"
            );
        }

        /// GS-A_5215, TUC_PKI_006: producedAt, thisUpdate and nextUpdate are read with 37.5 s
        /// of tolerance.
        #[test]
        fn gs_a_5215_time_window() {
            let pki = TestPki::new();
            let (ee, ca) = (&pki.ee_arzt, &pki.sub_ca_hba);
            let window = |now: Timestamp| {
                let result = verify_at(response!("good"), ee, ca, now).unwrap();
                (result.status == RevocationStatus::Good)
                    .then_some(())
                    .ok_or(result.reason)
            };
            let now = TestPki::NOW.0;
            window(Timestamp(now + 37)).unwrap();
            window(Timestamp(now - 37)).unwrap();
            assert_eq!(
                window(Timestamp(now + 38)).unwrap_err(),
                "OCSP response is 38 s old, more than the 37 s allowed"
            );
            // Ahead of NOW the delegate's own certificate is not valid yet; an answer the
            // CA signed itself shows the window alone.
            let early = verify_at(
                response!("issuer-signed"),
                &pki.sub_ca_hba,
                &pki.rca1,
                Timestamp(now - 38),
            )
            .unwrap();
            assert_eq!(early.reason, "OCSP producedAt lies 38 s in the future");

            let cached = ResponseCheck {
                max_response_age: Duration::from_hours(72),
                ..ResponseCheck::new(Timestamp(now + 86_400 + 38), algorithms::DEFAULT)
            };
            let result = verify_response(response!("good"), ee, ca, &cached).unwrap();
            assert_eq!(result.reason, "OCSP nextUpdate passed 38 s ago");
        }

        /// A_23225 2. and 4., OCSP-006: under the rule a response is valid while producedAt
        /// lies at most D, one hour, in the past and five minutes in the future; thisUpdate
        /// and nextUpdate are not read. One older than GS-A_5215's 37.5 s is marked aged.
        #[test]
        fn a_23225_time_window() {
            let pki = TestPki::new();
            let a_23225 = |der: &[u8], cert: &Certificate, issuer: &Certificate, now: u64, d| {
                let check = ResponseCheck {
                    rule: TimeRule::A23225,
                    max_response_age: d,
                    ..ResponseCheck::new(Timestamp(now), algorithms::DEFAULT)
                };
                verify_response(der, cert, issuer, &check).unwrap()
            };
            let at = |now, d| a_23225(response!("good"), &pki.ee_arzt, &pki.sub_ca_hba, now, d);
            let now = TestPki::NOW.0;
            let d = A_23225_MAX_RESPONSE_AGE;
            let fresh = at(now + 37, d);
            assert_eq!(fresh.status, RevocationStatus::Good, "{}", fresh.reason);
            assert!(!fresh.aged);
            for age in [50, 59 * 60] {
                let result = at(now + age, d);
                assert_eq!(
                    result.status,
                    RevocationStatus::Good,
                    "{age} s: {}",
                    result.reason
                );
                assert!(result.aged, "{age} s");
            }
            let late = at(now + 61 * 60, d);
            assert_eq!(late.status, RevocationStatus::Unknown);
            assert_eq!(
                late.reason,
                "OCSP response is 3660 s old, more than the 3600 s allowed by A_23225"
            );
            let past_next_update = at(now + 86_400 + 38, Duration::from_hours(72));
            assert_eq!(past_next_update.status, RevocationStatus::Good);

            // Ahead of NOW the delegate's own certificate is not valid yet; an answer the
            // CA signed itself shows the window alone.
            let ahead = |seconds| {
                a_23225(
                    response!("issuer-signed"),
                    &pki.sub_ca_hba,
                    &pki.rca1,
                    now - seconds,
                    d,
                )
            };
            assert_eq!(ahead(4 * 60).status, RevocationStatus::Good);
            let early = ahead(6 * 60);
            assert_eq!(early.status, RevocationStatus::Unknown);
            assert_eq!(
                early.reason,
                "OCSP producedAt lies 360 s in the future by A_23225"
            );
        }

        /// GS-A_5215, OCSP-006: without a profile or a call naming another rule, a response
        /// 38 s old is refused; one within the tolerance is not aged.
        #[test]
        fn gs_a_5215_is_the_default() {
            let pki = TestPki::new();
            let check = ResponseCheck::new(Timestamp(TestPki::NOW.0 + 38), algorithms::DEFAULT);
            assert_eq!(check.rule, TimeRule::GsA5215);
            let result =
                verify_response(response!("good"), &pki.ee_arzt, &pki.sub_ca_hba, &check).unwrap();
            assert_eq!(result.status, RevocationStatus::Unknown);
            let within = verify_at(
                response!("good"),
                &pki.ee_arzt,
                &pki.sub_ca_hba,
                Timestamp(TestPki::NOW.0 + 37),
            )
            .unwrap();
            assert_eq!(within.status, RevocationStatus::Good);
            assert!(!within.aged);
        }

        /// OCSP-006: the rule a checker was given wins over the profile's, and without
        /// either GS-A_5215 applies; a result reused from the cache stays aged.
        #[cfg(feature = "load")]
        #[test]
        fn ocsp_006_the_call_before_the_profile_before_gs_a_5215() {
            use crate::load::MockTransport;
            use crate::revocation::RevocationChecker;
            use crate::time::FixedClock;

            let pki = TestPki::new();
            let config = crate::TrustConfig::for_anchor(pki.rca1.der().to_vec());
            let store = TrustStore::new([pki.rca1.clone()]);
            let clock = FixedClock::new(Timestamp(TestPki::NOW.0 + 50));
            let good = || Ok(response!("good").to_vec());
            let run = |transport: &MockTransport, call: Option<TimeRule>, profile| {
                let mut checker = OcspChecker::new(&config, transport, || clock.now())
                    .with_responder_url("http://ocsp.test/");
                if let Some(rule) = call {
                    checker = checker.with_time_rule(rule);
                }
                futures_lite::future::block_on(checker.check_for(
                    &pki.ee_arzt,
                    &pki.sub_ca_hba,
                    &store,
                    profile,
                ))
                .unwrap()
            };
            for (call, profile, status) in [
                (None, None, RevocationStatus::Unknown),
                (None, Some(TimeRule::A23225), RevocationStatus::Good),
                (
                    Some(TimeRule::GsA5215),
                    Some(TimeRule::A23225),
                    RevocationStatus::Unknown,
                ),
                (
                    Some(TimeRule::A23225),
                    Some(TimeRule::GsA5215),
                    RevocationStatus::Good,
                ),
            ] {
                let transport = MockTransport::posting([good()]);
                let result = run(&transport, call, profile);
                assert_eq!(result.status, status, "call {call:?}, profile {profile:?}");
            }

            let transport = MockTransport::posting([good()]);
            let checker = OcspChecker::new(&config, &transport, || clock.now())
                .with_responder_url("http://ocsp.test/");
            let check = || {
                futures_lite::future::block_on(checker.check_for(
                    &pki.ee_arzt,
                    &pki.sub_ca_hba,
                    &store,
                    Some(TimeRule::A23225),
                ))
                .unwrap()
            };
            assert!(check().aged);
            clock.advance(Duration::from_secs(600));
            let cached = check();
            assert!(cached.from_cache && cached.aged);
            assert_eq!(transport.posts().len(), 1);
        }

        /// A_23225 2., OCSP-005: a cached response is bound by D as a fetched one is; one
        /// fetched 59 minutes after producedAt is reused for a minute, not for an hour.
        #[cfg(feature = "load")]
        #[test]
        fn a_23225_a_cached_response_is_reused_until_produced_at_plus_d() {
            use crate::load::MockTransport;
            use crate::revocation::RevocationChecker;
            use crate::time::FixedClock;

            let pki = TestPki::new();
            let config = crate::TrustConfig::for_anchor(pki.rca1.der().to_vec());
            let store = TrustStore::new([pki.rca1.clone()]);
            let clock = FixedClock::new(Timestamp(TestPki::NOW.0 + 59 * 60));
            let transport = MockTransport::posting([
                Ok(response!("good").to_vec()),
                Ok(response!("good").to_vec()),
            ]);
            let checker = OcspChecker::new(&config, &transport, || clock.now())
                .with_responder_url("http://ocsp.test/");
            let check = || {
                futures_lite::future::block_on(checker.check_for(
                    &pki.ee_arzt,
                    &pki.sub_ca_hba,
                    &store,
                    Some(TimeRule::A23225),
                ))
                .unwrap()
            };
            assert_eq!(check().status, RevocationStatus::Good);
            clock.advance(Duration::from_secs(59));
            assert!(check().from_cache);
            clock.advance(Duration::from_secs(2));
            let after = check();
            assert!(!after.from_cache);
            assert_eq!(after.status, RevocationStatus::Unknown);
            assert_eq!(transport.posts().len(), 2);
        }

        #[test]
        fn undecodable_and_unsuccessful() {
            let pki = TestPki::new();
            let (ee, ca) = (&pki.ee_arzt, &pki.sub_ca_hba);
            for (der, message) in [
                (&b"<html>"[..], "OCSP response could not be decoded"),
                (
                    &[0x30, 0x03, 0x0a, 0x01, 0x03],
                    "OCSP responder answered TryLater",
                ),
                (
                    &[0x30, 0x03, 0x0a, 0x01, 0x00],
                    "OCSP response is successful but carries no response",
                ),
            ] {
                let error = verify(der, ee, ca).unwrap_err();
                assert_eq!(error.code, ErrorCode::OcspUnavailable);
                assert_eq!(error.message, message);
            }
        }

        #[cfg(feature = "load")]
        #[test]
        fn checker_posts_and_verifies() {
            use crate::load::{MockTransport, TransportError, TransportErrorKind};
            use crate::revocation::RevocationChecker;

            let pki = TestPki::new();
            let config = crate::TrustConfig::for_anchor(pki.rca1.der().to_vec());
            let refused = || {
                Err(TransportError {
                    kind: TransportErrorKind::Network,
                    message: "connection refused".into(),
                    retryable: true,
                })
            };
            let transport = MockTransport::posting([
                Ok(response!("good").to_vec()),
                refused(),
                refused(),
                refused(),
                refused(),
            ]);
            let store = TrustStore::new([pki.rca1.clone()]);
            let checker = OcspChecker::new(&config, &transport, || TestPki::NOW)
                .with_responder_url("http://ocsp.test/")
                .with_cache_ttl(Duration::ZERO);
            let result = futures_lite::future::block_on(checker.check(
                &pki.ee_arzt,
                &pki.sub_ca_hba,
                &store,
            ))
            .unwrap();
            assert_eq!(result.status, RevocationStatus::Good);
            assert_eq!(result.responder_url, "http://ocsp.test/");
            let posts = transport.posts();
            assert_eq!(posts[0].0, "http://ocsp.test/");
            assert_eq!(posts[0].1, request(&pki.ee_arzt, &pki.sub_ca_hba));

            let error = futures_lite::future::block_on(checker.check(
                &pki.ee_arzt,
                &pki.sub_ca_hba,
                &store,
            ))
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::OcspUnavailable);
            assert_eq!(
                error.to_string(),
                "ti-pki[ocsp_unavailable]: OCSP responder http://ocsp.test/ unreachable \
                 (4 attempts; resting until 2026-01-01T00:05:00Z): \"Dr. Arzt TEST-ONLY\": \
                 network error: connection refused"
            );
            assert_eq!(transport.posts().len(), 5);

            let without_url = OcspChecker::new(&config, &transport, || TestPki::NOW);
            let result = futures_lite::future::block_on(without_url.check(
                &pki.ee_arzt,
                &pki.sub_ca_hba,
                &store,
            ))
            .unwrap();
            assert_eq!(result.status, RevocationStatus::Unknown);
            assert!(result.reason.starts_with("no OCSP responder URL"));
        }

        /// A_30044 (4), A_30046 (3): an OCSP status error is repeated up to three times,
        /// then the responder rests for five minutes.
        #[cfg(feature = "load")]
        #[test]
        fn ocsp_005_status_errors_are_repeated_then_the_responder_rests() {
            use crate::load::MockTransport;
            use crate::revocation::RevocationChecker;
            use crate::time::FixedClock;

            const TRY_LATER: [u8; 5] = [0x30, 0x03, 0x0a, 0x01, 0x03];
            let pki = TestPki::new();
            let config = crate::TrustConfig::for_anchor(pki.rca1.der().to_vec());
            let store = TrustStore::new([pki.rca1.clone()]);
            let try_later = || Ok(TRY_LATER.to_vec());
            let transport = MockTransport::posting([
                try_later(),
                try_later(),
                Ok(response!("good").to_vec()),
                try_later(),
                try_later(),
                try_later(),
                try_later(),
                Ok(response!("good").to_vec()),
            ]);
            let clock = FixedClock::new(TestPki::NOW);
            let checker = OcspChecker::new(&config, &transport, || clock.now())
                .with_responder_url("http://ocsp.test/")
                .with_cache_ttl(Duration::ZERO);
            let check = || {
                futures_lite::future::block_on(checker.check(&pki.ee_arzt, &pki.sub_ca_hba, &store))
            };

            assert_eq!(check().unwrap().status, RevocationStatus::Good);
            assert_eq!(transport.posts().len(), 3);

            let error = check().unwrap_err();
            assert_eq!(error.code, ErrorCode::OcspUnavailable);
            assert_eq!(
                error.message,
                "OCSP responder http://ocsp.test/ answered TryLater \
                 (4 attempts; resting until 2026-01-01T00:05:00Z)"
            );
            assert_eq!(transport.posts().len(), 7);

            clock.advance(Duration::from_secs(299));
            let resting = check().unwrap_err();
            assert_eq!(
                resting.message,
                "OCSP responder http://ocsp.test/ rests until 2026-01-01T00:05:00Z after \
                 repeated failures"
            );
            assert_eq!(
                transport.posts().len(),
                7,
                "a resting responder is not asked"
            );

            clock.advance(Duration::from_secs(1));
            // The answer is from NOW; five minutes on it is too old for the window.
            let result = check().unwrap();
            assert_eq!(transport.posts().len(), 8);
            assert_eq!(result.status, RevocationStatus::Unknown);
            assert!(
                result.reason.ends_with("more than the 37 s allowed"),
                "{}",
                result.reason
            );
        }

        /// A_30046 (6): good and revoked results are reused for an hour, at most until
        /// nextUpdate; unknown results and errors are not.
        #[cfg(feature = "load")]
        #[test]
        fn ocsp_005_results_are_cached() {
            use crate::load::MockTransport;
            use crate::revocation::RevocationChecker;
            use crate::time::FixedClock;

            let pki = TestPki::new();
            let config = crate::TrustConfig::for_anchor(pki.rca1.der().to_vec());
            let store = TrustStore::new([pki.rca1.clone()]);
            let transport = MockTransport::posting([
                Ok(response!("good").to_vec()),
                Ok(response!("unknown").to_vec()),
                Ok(response!("unknown").to_vec()),
            ]);
            let clock = FixedClock::new(TestPki::NOW);
            let checker = OcspChecker::new(&config, &transport, || clock.now())
                .with_responder_url("http://ocsp.test/");
            let check = |ee: &Certificate| {
                futures_lite::future::block_on(checker.check(ee, &pki.sub_ca_hba, &store))
            };

            let first = check(&pki.ee_arzt).unwrap();
            assert_eq!(first.status, RevocationStatus::Good);
            assert!(!first.from_cache);
            clock.advance(Duration::from_secs(3599));
            assert_eq!(
                check(&pki.ee_arzt).unwrap(),
                RevocationResult {
                    from_cache: true,
                    ..first
                },
                "reused within the hour"
            );
            assert_eq!(transport.posts().len(), 1);

            clock.advance(Duration::from_secs(1));
            let after = check(&pki.ee_arzt).unwrap();
            assert_eq!(after.status, RevocationStatus::Unknown, "{}", after.reason);
            assert_eq!(transport.posts().len(), 2, "asked again after the hour");
            check(&pki.ee_arzt).unwrap();
            assert_eq!(
                transport.posts().len(),
                3,
                "an unknown result is not reused"
            );
        }

        #[cfg(feature = "load")]
        #[test]
        fn results_persist_in_a_store_and_are_verified_again_when_read() {
            use crate::load::{CacheStore, MemoryCacheStore, MockTransport};
            use crate::revocation::RevocationChecker;
            use crate::time::FixedClock;

            let pki = TestPki::new();
            let config = crate::TrustConfig::for_anchor(pki.rca1.der().to_vec());
            let store = TrustStore::new([pki.rca1.clone()]);
            let shared = std::sync::Arc::new(MemoryCacheStore::new());
            let clock = FixedClock::new(TestPki::NOW);
            // A process: its own checker and memory, the shared store.
            let run = |answers: Vec<Result<Vec<u8>, crate::load::TransportError>>| {
                let transport = MockTransport::posting(answers);
                let checker = OcspChecker::new(&config, &transport, || clock.now())
                    .with_responder_url("http://ocsp.test/")
                    .with_store(std::sync::Arc::clone(&shared));
                let result = futures_lite::future::block_on(checker.check(
                    &pki.ee_arzt,
                    &pki.sub_ca_hba,
                    &store,
                ));
                (result, transport.posts().len())
            };

            let (first, posts) = run(vec![Ok(response!("good").to_vec())]);
            let first = first.unwrap();
            assert_eq!(
                (first.status, first.from_cache, posts),
                (RevocationStatus::Good, false, 1)
            );

            clock.advance(Duration::from_mins(30));
            let (second, posts) = run(vec![]);
            let second = second.unwrap();
            assert_eq!(posts, 0, "a second process asks nobody within the hour");
            assert_eq!(
                (second.status, second.from_cache),
                (RevocationStatus::Good, true)
            );
            assert_eq!(second.checked_at, first.checked_at, "as of the fetch");
            assert_eq!(second.responder_url, "http://ocsp.test/");

            // A planted entry under the same key does not verify and is passed over.
            let key = futures_lite::future::block_on(async {
                let request = super::request(&pki.ee_arzt, &pki.sub_ca_hba);
                let key = crate::ocsp::checker::store_key(&request);
                (key.clone(), shared.get(&key).await.unwrap().unwrap())
            });
            let mut planted = key.1.clone();
            let last = planted.body.len() - 1;
            planted.body[last] ^= 1;
            futures_lite::future::block_on(shared.put(&key.0, &planted)).unwrap();
            let (third, posts) = run(vec![Ok(response!("good").to_vec())]);
            assert_eq!(
                (third.unwrap().from_cache, posts),
                (false, 1),
                "the responder answered"
            );

            clock.advance(Duration::from_secs(3600));
            let (_, posts) = run(vec![Ok(response!("unknown").to_vec())]);
            assert_eq!(posts, 1, "asked again once the hour is over");
            let (_, posts) = run(vec![Ok(response!("unknown").to_vec())]);
            assert_eq!(posts, 1, "an unknown result is not stored");
        }
    }
}
