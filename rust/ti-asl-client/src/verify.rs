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

//! gemSpec_Krypt A_26938: the client's checks of the server's signed public keys, decided
//! here and not by the host (backlog doc-8, finding 6: libasl leaves them to a callback).
//!
//! The host hands in the trust material, the TI's roots and the verified TSL's CAs as
//! ti-pki's [`TrustStore`], and the role it expects of the server's certificate; the clock
//! is a parameter. Whether a check that does not hold refuses the handshake is the
//! [`Verification`] mode's (TASK-342): only [`Verification::Enforce`] refuses, and it
//! cannot be had without trust material.

use core::fmt;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::sync::Arc;

use const_oid::ObjectIdentifier;
use p256::ecdsa::signature::Verifier as _;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use ti_pki::ocsp::{ResponseCheck, verify_response};
use ti_pki::{
    Certificate, CertificateType, ErrorCode, RevocationMode, RevocationStatus, Timestamp,
    TrustConfig, TrustStore, Validator,
};

use ti_types::Tier;

use crate::error::Error;
use crate::messages::{CertData, PublicKeys, SignedPublicKeys};

/// GS-A_4446-21: the role of a ZETA Guard's certificate, `oid_zeta-guard`, which the
/// DiPag-Fachdienst (A_27422-02) names for its ZETA/ASL signer.
pub const ROLE_ZETA_GUARD: ObjectIdentifier = ti_pki::oid::TECH_ROLE_ZETA_GUARD;

/// A_26938: the stapled OCSP response may be at most 24 hours old.
pub const MAX_OCSP_AGE: Duration = Duration::from_hours(24);

/// A check of A_26938, in the order the client runs them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Check {
    /// `exp` of the public keys lies after now.
    Expiry,
    /// The ECDH key of the public keys is a point of P-256.
    EcdhKey,
    /// The ML-KEM-768 key of the public keys passes FIPS 203's check.
    MlKemKey,
    /// `cert_hash` is the SHA-256 of the CertData's certificate.
    CertHash,
    /// The certificate is within its validity period.
    Validity,
    /// The certificate chains to a root of the TI.
    Chain,
    /// The certificate is a C.FD.AUT of the component PKI.
    ComponentPki,
    /// The certificate has the role the client expects.
    Role,
    /// The stapled OCSP response says good and is at most 24 hours old.
    Ocsp,
    /// `signature-ES256` is the certificate's signature over `signed_pub_keys`.
    Signature,
}

impl Check {
    /// Every check, in the order the client runs them.
    pub const ALL: [Check; 10] = [
        Check::Expiry,
        Check::EcdhKey,
        Check::MlKemKey,
        Check::CertHash,
        Check::Validity,
        Check::Chain,
        Check::ComponentPki,
        Check::Role,
        Check::Ocsp,
        Check::Signature,
    ];
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Check::Expiry => "exp",
            Check::EcdhKey => "ECDH_PK",
            Check::MlKemKey => "ML-KEM-768_PK",
            Check::CertHash => "cert_hash",
            Check::Validity => "certificate validity",
            Check::Chain => "certificate chain",
            Check::ComponentPki => "component PKI (C.FD.AUT)",
            Check::Role => "certificate role",
            Check::Ocsp => "ocsp_response",
            Check::Signature => "signature-ES256",
        })
    }
}

/// What came of a check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Outcome {
    /// It held.
    Held,
    /// It did not hold, for the fixed reason given; it quotes nothing of the peer's.
    Failed(&'static str),
    /// It was not run, for the fixed reason given.
    NotChecked(&'static str),
}

/// The format of a signature that verified (doc-9 R5): the specification asks for `r ‖ s`,
/// ngx_pep signs with OpenSSL and sends DER.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureFormat {
    /// `r ‖ s`, 64 bytes (RFC 7515 §A.3).
    Raw,
    /// An ASN.1 `ECDSA-Sig-Value` in DER.
    Der,
}

/// Every check of A_26938 with its outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyReport {
    checks: Vec<(Check, Outcome)>,
    signature_format: Option<SignatureFormat>,
}

impl KeyReport {
    /// The checks with their outcomes, in the order they ran.
    pub fn checks(&self) -> &[(Check, Outcome)] {
        &self.checks
    }

    /// The outcome of `check`.
    pub fn outcome(&self, check: Check) -> Option<Outcome> {
        self.checks
            .iter()
            .find(|(c, _)| *c == check)
            .map(|(_, o)| *o)
    }

    /// Whether every check ran and held.
    pub fn all_held(&self) -> bool {
        self.checks.iter().all(|(_, o)| *o == Outcome::Held)
    }

    /// The first check that did not run or did not hold.
    pub fn first_gap(&self) -> Option<Check> {
        self.checks
            .iter()
            .find(|(_, o)| *o != Outcome::Held)
            .map(|(c, _)| *c)
    }

    /// Under enforce: the first of [`Check::ALL`] that is missing from the report or did not
    /// hold. Asked of every check rather than of those recorded, so that a path that
    /// records fewer cannot pass for one where all held.
    pub(crate) fn first_not_held(&self) -> Option<Check> {
        Check::ALL
            .into_iter()
            .find(|check| self.outcome(*check) != Some(Outcome::Held))
    }

    /// The format the signature verified in, if it did.
    pub fn signature_format(&self) -> Option<SignatureFormat> {
        self.signature_format
    }

    fn record(&mut self, check: Check, outcome: Outcome) {
        self.checks.push((check, outcome));
    }
}

/// The TI's trust for the server's certificate: the store its chain must reach, the
/// algorithms of the configuration, and the role the client expects (A_26938).
#[derive(Clone, Debug)]
pub struct Trust {
    config: TrustConfig,
    store: Arc<TrustStore>,
    role: ObjectIdentifier,
}

impl Trust {
    /// Trust in `store`, the roots and the verified TSL's CAs (A_26923), with `config`'s
    /// algorithms and clock skew, for a server whose certificate has the role `role`, such
    /// as [`ROLE_ZETA_GUARD`].
    pub fn new(config: TrustConfig, store: Arc<TrustStore>, role: ObjectIdentifier) -> Trust {
        Trust {
            config,
            store,
            role,
        }
    }

    /// ti-pki's check of the configuration for `tier`: no TEST-ONLY anchor, strict
    /// revocation and no expired certificates in production.
    pub(crate) fn check_tier(&self, tier: Tier) -> Result<(), Error> {
        self.config
            .validate(tier)
            .map_err(|_| Error::Config("the trust material does not fit the tier"))
    }
}

/// How the client treats the checks of A_26938 (TASK-342).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Verification {
    /// Every check must hold, or the handshake ends before message 3.
    Enforce(Trust),
    /// Every check runs that can; the session carries the report, the handshake goes on.
    Warn(Option<Trust>),
    /// Only the checks the protocol cannot do without run: the keys must be usable.
    Off,
}

impl Verification {
    pub(crate) fn trust(&self) -> Option<&Trust> {
        match self {
            Verification::Enforce(trust) | Verification::Warn(Some(trust)) => Some(trust),
            Verification::Warn(None) | Verification::Off => None,
        }
    }

    pub(crate) fn needs_cert_data(&self) -> bool {
        !matches!(self, Verification::Off)
    }
}

/// The CertData the host handed in, as far as it decoded.
#[derive(Clone, Copy)]
pub(crate) enum Fetched<'a> {
    /// The host has none.
    Missing,
    /// The host's bytes are no CertData; under warn the report says so rather than that
    /// there was none.
    Undecodable,
    Decoded(&'a CertData),
}

/// The checks of the certificate and the signature; the keys' own checks (`exp`, ECDH,
/// ML-KEM) are recorded by the caller before.
pub(crate) fn check_certificate(
    report: &mut KeyReport,
    signed: &SignedPublicKeys,
    cert_data: Fetched<'_>,
    trust: Option<&Trust>,
    now: Timestamp,
) {
    let cert_data = match cert_data {
        Fetched::Decoded(cert_data) => cert_data,
        Fetched::Missing | Fetched::Undecodable => {
            let outcome = if matches!(cert_data, Fetched::Missing) {
                Outcome::NotChecked("no CertData")
            } else {
                Outcome::Failed("the CertData does not decode")
            };
            for check in [
                Check::CertHash,
                Check::Validity,
                Check::Chain,
                Check::ComponentPki,
                Check::Role,
                Check::Ocsp,
                Check::Signature,
            ] {
                report.record(check, outcome);
            }
            return;
        }
    };

    let hash = Sha256::digest(&cert_data.cert);
    report.record(
        Check::CertHash,
        if bool::from(hash.as_slice().ct_eq(&signed.cert_hash)) {
            Outcome::Held
        } else {
            Outcome::Failed("not the SHA-256 of the CertData certificate")
        },
    );

    let Ok(leaf) = Certificate::from_der(&cert_data.cert) else {
        for check in [
            Check::Validity,
            Check::Chain,
            Check::ComponentPki,
            Check::Role,
            Check::Ocsp,
            Check::Signature,
        ] {
            report.record(
                check,
                Outcome::Failed("the CertData certificate does not parse"),
            );
        }
        return;
    };

    match trust {
        Some(trust) => check_path(report, &leaf, cert_data, signed, trust, now),
        None => {
            for check in [
                Check::Validity,
                Check::Chain,
                Check::ComponentPki,
                Check::Role,
                Check::Ocsp,
            ] {
                report.record(check, Outcome::NotChecked("no trust material"));
            }
        }
    }

    match verify_signature(&leaf, &signed.signed_pub_keys, &signed.signature) {
        Ok(format) => {
            report.signature_format = Some(format);
            report.record(Check::Signature, Outcome::Held);
        }
        Err(reason) => report.record(Check::Signature, Outcome::Failed(reason)),
    }
}

fn check_path(
    report: &mut KeyReport,
    leaf: &Certificate,
    cert_data: &CertData,
    signed: &SignedPublicKeys,
    trust: &Trust,
    now: Timestamp,
) {
    let mut candidates = vec![leaf.clone()];
    candidates.extend(
        core::iter::once(&cert_data.ca)
            .chain(&cert_data.rca_chain)
            .filter_map(|der| Certificate::from_der(der).ok()),
    );
    let mut validator = Validator::new(&trust.config, Arc::clone(&trust.store))
        .with_type_baseline(CertificateType::FdAut);
    validator.accepted_types = vec![CertificateType::FdAut];
    validator.required_role_oids = vec![trust.role];
    // A_26938 asks for a certificate within its validity period, whatever the host's
    // configuration lets ti-pki accept elsewhere.
    validator.allow_expired = false;
    // The status is the stapled response's, checked below by A_26938's own rule.
    validator.revocation = RevocationMode::Disabled;
    let Some(Ok(result)) =
        now_or_never(validator.validate(&candidates, now, &ti_pki::revocation::Unchecked))
    else {
        for check in [
            Check::Validity,
            Check::Chain,
            Check::ComponentPki,
            Check::Role,
            Check::Ocsp,
        ] {
            report.record(
                check,
                Outcome::Failed("the certificate could not be validated"),
            );
        }
        return;
    };

    let failed = |codes: &[ErrorCode]| result.errors.iter().any(|e| codes.contains(&e.code));
    let validity = [ErrorCode::Expired, ErrorCode::NotYetValid];
    let component = [
        ErrorCode::ProfileTypeMismatch,
        ErrorCode::ProfileNotDetected,
        ErrorCode::PolicyMismatch,
        ErrorCode::KeyUsageMismatch,
        ErrorCode::CertTypeCaNotAuthorized,
    ];
    let role = [ErrorCode::RoleOidMissing];
    let chain_failed = result.errors.iter().any(|e| {
        !validity.contains(&e.code) && !component.contains(&e.code) && !role.contains(&e.code)
    });
    report.record(
        Check::Validity,
        if failed(&validity) {
            Outcome::Failed("the certificate is outside its validity period")
        } else {
            Outcome::Held
        },
    );
    report.record(
        Check::Chain,
        if chain_failed {
            Outcome::Failed("the certificate does not chain to a root of the TI")
        } else {
            Outcome::Held
        },
    );
    report.record(
        Check::ComponentPki,
        if failed(&component) {
            Outcome::Failed("the certificate is not a C.FD.AUT of the component PKI")
        } else {
            Outcome::Held
        },
    );
    // ti-pki asks for the role only of a certificate that is valid otherwise.
    report.record(
        Check::Role,
        if failed(&role) {
            Outcome::Failed("the certificate lacks the expected role")
        } else if result.valid {
            Outcome::Held
        } else {
            Outcome::NotChecked("the certificate is not valid otherwise")
        },
    );

    report.record(Check::Ocsp, check_ocsp(signed, &result.chain, trust, now));
}

fn check_ocsp(
    signed: &SignedPublicKeys,
    chain: &[Certificate],
    trust: &Trust,
    now: Timestamp,
) -> Outcome {
    let Some(response) = signed.ocsp_response.as_deref() else {
        return Outcome::Failed("missing");
    };
    let (Some(leaf), Some(issuer)) = (chain.first(), chain.get(1)) else {
        return Outcome::NotChecked("no issuer of the certificate");
    };
    let check = ResponseCheck {
        max_response_age: MAX_OCSP_AGE,
        store: Some(&trust.store),
        ..ResponseCheck::new(now, &trust.config.algorithms)
    };
    match verify_response(response, leaf, issuer, &check) {
        Ok(status) if status.status == RevocationStatus::Good => Outcome::Held,
        Ok(status) if status.status == RevocationStatus::Revoked => Outcome::Failed("revoked"),
        Ok(_) => Outcome::Failed("status unknown, or older than 24 hours"),
        Err(_) => Outcome::Failed("not a valid response for the certificate"),
    }
}

/// doc-9 R5: the ES256 signature over `signed_pub_keys`, as `r ‖ s` or as DER, under the
/// certificate's P-256 key.
fn verify_signature(
    leaf: &Certificate,
    message: &[u8],
    signature: &[u8],
) -> Result<SignatureFormat, &'static str> {
    const ID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    const SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
    let info = leaf.public_key_info();
    let curve = info
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
    if info.algorithm.oid != ID_EC_PUBLIC_KEY || curve != Some(SECP256R1) {
        return Err("the certificate's key is not a P-256 key");
    }
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(leaf.public_key())
        .map_err(|_| "the certificate's key is not a P-256 key")?;
    verify_es256(&key, message, signature)
}

/// doc-9 R5: 64 bytes are read as `r ‖ s` first; a DER signature can be 64 bytes long too,
/// so one that does not verify as `r ‖ s` is tried as DER before it is refused.
fn verify_es256(
    key: &p256::ecdsa::VerifyingKey,
    message: &[u8],
    signature: &[u8],
) -> Result<SignatureFormat, &'static str> {
    let verifies = |parsed: Result<p256::ecdsa::Signature, _>| {
        parsed.is_ok_and(|parsed| key.verify(message, &parsed).is_ok())
    };
    if signature.len() == 64 && verifies(p256::ecdsa::Signature::from_slice(signature)) {
        return Ok(SignatureFormat::Raw);
    }
    if verifies(p256::ecdsa::Signature::from_der(signature)) {
        return Ok(SignatureFormat::Der);
    }
    Err("not an ES256 signature that verifies over signed_pub_keys")
}

/// The keys' own checks of A_26938, which need neither certificate nor trust: `exp`
/// after now; the ECDH and ML-KEM keys are checked where they are parsed, before.
pub(crate) fn check_expiry(report: &mut KeyReport, keys: &PublicKeys, now: Timestamp) {
    report.record(
        Check::Expiry,
        if keys.exp > now.0 {
            Outcome::Held
        } else {
            Outcome::Failed("not after now")
        },
    );
}

pub(crate) fn new_report() -> KeyReport {
    KeyReport {
        checks: Vec::new(),
        signature_format: None,
    }
}

pub(crate) fn record_held(report: &mut KeyReport, check: Check) {
    report.record(check, Outcome::Held);
}

/// Runs `future` to its end if it needs no waking: ti-pki's validation is async for its
/// revocation sources, and with revocation off it never waits.
fn now_or_never<F: Future>(future: F) -> Option<F::Output> {
    let mut context = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut context) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

#[cfg(test)]
mod tests {
    use p256::elliptic_curve::ops::Reduce;
    use p256::elliptic_curve::point::AffineCoordinates as _;
    use p256::{FieldBytes, ProjectivePoint, Scalar};

    use super::*;

    /// A_26938: under enforce a report must hold every check; one that lacks a check does
    /// not pass for one where all held.
    #[test]
    fn a_26938_enforce_asks_for_every_check() {
        let mut report = new_report();
        record_held(&mut report, Check::Expiry);
        assert!(report.all_held());
        assert_eq!(report.first_gap(), None);
        assert_eq!(report.first_not_held(), Some(Check::EcdhKey));
        for check in Check::ALL.into_iter().skip(1) {
            record_held(&mut report, check);
        }
        assert_eq!(report.first_not_held(), None);
    }

    /// doc-9 R5: a DER signature of exactly 64 bytes verifies as DER. The key is made for
    /// the signature: Q = r⁻¹(s·R − e·G), with R chosen so that r has 32 bytes and s so
    /// that it has 26, which makes `30 3e 02 20 r 02 1a s` 64 bytes long.
    #[test]
    fn doc_9_r5_a_der_signature_of_64_bytes_verifies() {
        let message = b"signed_pub_keys";
        let e = <Scalar as Reduce<FieldBytes>>::reduce(&Sha256::digest(message));
        let mut s_bytes = FieldBytes::default();
        s_bytes[6] = 0x01;
        s_bytes[31] = 0x01;
        let s = <Scalar as Reduce<FieldBytes>>::reduce(&s_bytes);
        let (r_point, r) = (1u64..=64)
            .map(|k| {
                let point = ProjectivePoint::GENERATOR * Scalar::from(k);
                (point, point.to_affine().x())
            })
            .find(|(_, x)| x[0] != 0 && x[0] < 0x80)
            .unwrap();
        let r_scalar = <Scalar as Reduce<FieldBytes>>::reduce(&r);
        let q = (r_point * s - ProjectivePoint::GENERATOR * e) * r_scalar.invert().unwrap();
        let key = p256::ecdsa::VerifyingKey::from_affine(q.to_affine()).unwrap();
        let mut der = vec![0x30, 0x3e, 0x02, 0x20];
        der.extend_from_slice(&r);
        der.extend_from_slice(&[0x02, 0x1a]);
        der.extend_from_slice(&s_bytes[6..]);
        assert_eq!(der.len(), 64);
        assert_eq!(verify_es256(&key, message, &der), Ok(SignatureFormat::Der));
        assert!(verify_es256(&key, b"another message", &der).is_err());
    }
}
