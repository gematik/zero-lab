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

//! Errors of the crate's own API ([`Error`]) and the findings of a validation
//! ([`ValidationError`], [`ValidationWarning`]), each carrying a stable, machine-readable
//! [`ErrorCode`]. A validation result reports findings rather than returning [`Error`],
//! so a rejected certificate is an outcome, not a failure of the call.

use core::fmt;
use std::sync::Arc;

/// Failure of a call into the crate, as opposed to a certificate that failed
/// validation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// DER input could not be decoded.
    #[error("DER decoding failed: {0}")]
    Der(#[from] der::Error),

    /// PEM input could not be decoded.
    #[error("PEM decoding failed: {0}")]
    Pem(#[from] pem_rfc7468::Error),

    /// A certificate decoded as DER but a structure inside it is not what its
    /// specification allows.
    #[error("malformed {what}: {reason}")]
    Malformed {
        /// The structure, e.g. `admission extension`.
        what: &'static str,
        /// What is wrong with it.
        reason: String,
    },

    /// The parts of a [`TrustConfig`](crate::TrustConfig) contradict each other or
    /// the tier it is used in.
    #[error("inconsistent trust configuration: {reason}")]
    InconsistentConfig {
        /// Which rule the configuration broke.
        reason: &'static str,
    },
}

/// Stable identifier for a validation failure reason. Callers match on the
/// code rather than on message text.
///
/// PROF-032: the string forms ([`ErrorCode::as_str`]) are identical to the Go
/// implementation's, and the `SE_*` references name the matching gemLibPki
/// `GemPkiException` codes, so log lines and metrics stay comparable across
/// implementations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// The certificate is revoked per OCSP. (SE_1016)
    Revoked,
    /// The OCSP response signature failed verification. (SE_1033)
    OcspResponseInvalid,
    /// The OCSP responder certificate is not trusted. (SE_1023)
    OcspResponderUntrusted,
    /// The OCSP responder is unreachable or returned non-success. (SE_1029)
    OcspUnavailable,
    /// A certificate of the chain carries a critical extension this crate does not
    /// process, which RFC 5280 §4.2 requires to reject. `ti-pki`'s own code; gemLibPki
    /// reports its stricter variant as a custom exception, without an SE code.
    UnrecognizedCriticalExtension,
    /// Warning only: the OCSP responder is not authorized under RFC 6960, but was
    /// accepted because the verified TSL lists it as an OCSP service (TUC_PKI_006 step 5).
    /// `ti-pki`'s own code.
    OcspResponderNotRfc6960,
    /// The fully qualified domain name in the end entity's commonName is not the one
    /// expected (A_30046 (5) of C_12791). `ti-pki`'s own code.
    FqdnMismatch,
    /// A required profession or role OID is not present in the admission
    /// extension. (SE_1036)
    RoleOidMissing,
    /// The certificate's notAfter is in the past. (SE_1018)
    Expired,
    /// The certificate's notBefore is in the future. (SE_1018)
    NotYetValid,
    /// The chain cannot be built to a trusted root, or an
    /// AuthorityKeyIdentifier/SubjectKeyIdentifier mismatch was detected.
    /// (SE_1041)
    ChainIncomplete,
    /// A required CertificatePolicy OID is not asserted.
    PolicyMismatch,
    /// Signature verification failed at some level of the chain.
    SignatureInvalid,
    /// A required KeyUsage or ExtendedKeyUsage is missing.
    KeyUsageMismatch,
    /// The end-entity public key is of a kind gemSpec_Krypt never admitted
    /// for a TI certificate.
    KeyNotAdmissible,
    /// Warning only: the end-entity public key is past its gemSpec_Krypt
    /// "zulässig bis" date.
    KeyPhasedOut,
    /// Automatic profile selection found no Tab_PKI_405 type marker and the
    /// admission fallback could not infer one; only the chain was validated.
    ProfileNotDetected,
    /// Automatic profile selection found several profiles for the type and
    /// none claims it; only the chain was validated.
    ProfileAmbiguous,
    /// An explicitly chosen profile does not accept the detected type;
    /// validation ran under it anyway.
    ProfileTypeMismatch,
    /// The issuing CA's entry in the verified TSL does not list the end entity's
    /// certificate type (TUC_PKI_007 step 9a, CERT_TYPE_CA_NOT_AUTHORIZED, 1061).
    CertTypeCaNotAuthorized,
    /// The TSL lists the issuing CA as revoked, and the end entity was issued at or
    /// after its `StatusStartingTime` (Tab_PKI_271, TUC_PKI_002 step 5).
    CaRevokedInTsl,
    /// A CA of the chain is not one the verified TSL names as in use.
    CaNotInTsl,
    /// Warning only: the TSL lists the issuing CA as revoked, but the end entity was
    /// issued before its `StatusStartingTime`, so it is treated as usual (Tab_PKI_271).
    IssuedBeforeCaRevocation,
    /// Warning only: OCSP reports the certificate revoked, but its `revocationTime` lies
    /// after the reference time, so it was valid then (TUC_PKI_006 variant 8a).
    RevokedAfterReferenceTime,
    /// Warning only: a CA of the chain has expired while the certificate below it is
    /// still valid, which the Kompromissmodell for nonQES certificates of HBA and SMC-B
    /// accepts, as the CA was valid when it issued it (gemKPT_PKI_TIP 2.4.2, gemSpec_PKI
    /// Tab_PKI_271).
    CaExpired,
    /// Warning only: the end entity's OCSP response was accepted although its `producedAt`
    /// was more than GS-A_5215's 37.5 s old when it was fetched, under A_23225 or a maximum
    /// age the call raised. `ti-pki`'s own code.
    OcspResponseOld,
}

impl ErrorCode {
    /// Every code, in declaration order: for schemas and documentation that list them.
    pub const ALL: &[ErrorCode] = &[
        ErrorCode::Revoked,
        ErrorCode::OcspResponseInvalid,
        ErrorCode::OcspResponderUntrusted,
        ErrorCode::OcspUnavailable,
        ErrorCode::UnrecognizedCriticalExtension,
        ErrorCode::OcspResponderNotRfc6960,
        ErrorCode::FqdnMismatch,
        ErrorCode::RoleOidMissing,
        ErrorCode::Expired,
        ErrorCode::NotYetValid,
        ErrorCode::ChainIncomplete,
        ErrorCode::PolicyMismatch,
        ErrorCode::SignatureInvalid,
        ErrorCode::KeyUsageMismatch,
        ErrorCode::KeyNotAdmissible,
        ErrorCode::KeyPhasedOut,
        ErrorCode::ProfileNotDetected,
        ErrorCode::ProfileAmbiguous,
        ErrorCode::ProfileTypeMismatch,
        ErrorCode::CertTypeCaNotAuthorized,
        ErrorCode::CaRevokedInTsl,
        ErrorCode::CaNotInTsl,
        ErrorCode::IssuedBeforeCaRevocation,
        ErrorCode::RevokedAfterReferenceTime,
        ErrorCode::CaExpired,
        ErrorCode::OcspResponseOld,
    ];

    /// The stable string form, as used in logs and by the Go implementation.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::Revoked => "revoked",
            ErrorCode::OcspResponseInvalid => "ocsp_response_invalid",
            ErrorCode::OcspResponderUntrusted => "ocsp_responder_untrusted",
            ErrorCode::OcspUnavailable => "ocsp_unavailable",
            ErrorCode::OcspResponderNotRfc6960 => "ocsp_responder_not_rfc6960",
            ErrorCode::UnrecognizedCriticalExtension => "unrecognized_critical_extension",
            ErrorCode::FqdnMismatch => "fqdn_mismatch",
            ErrorCode::RoleOidMissing => "role_oid_missing",
            ErrorCode::Expired => "expired",
            ErrorCode::NotYetValid => "not_yet_valid",
            ErrorCode::ChainIncomplete => "chain_incomplete",
            ErrorCode::PolicyMismatch => "policy_mismatch",
            ErrorCode::SignatureInvalid => "signature_invalid",
            ErrorCode::KeyUsageMismatch => "key_usage_mismatch",
            ErrorCode::KeyNotAdmissible => "key_not_admissible",
            ErrorCode::KeyPhasedOut => "key_phased_out",
            ErrorCode::ProfileNotDetected => "profile_not_detected",
            ErrorCode::ProfileAmbiguous => "profile_ambiguous",
            ErrorCode::ProfileTypeMismatch => "profile_type_mismatch",
            ErrorCode::CertTypeCaNotAuthorized => "cert_type_ca_not_authorized",
            ErrorCode::CaRevokedInTsl => "ca_revoked_in_tsl",
            ErrorCode::CaNotInTsl => "ca_not_in_tsl",
            ErrorCode::IssuedBeforeCaRevocation => "issued_before_ca_revocation",
            ErrorCode::RevokedAfterReferenceTime => "revoked_after_reference_time",
            ErrorCode::CaExpired => "ca_expired",
            ErrorCode::OcspResponseOld => "ocsp_response_old",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single validation failure, usually attributable to one certificate of a chain.
/// Several of them make up a [`ValidationResult`](crate::validate::ValidationResult).
#[derive(Clone, Debug, thiserror::Error)]
pub struct ValidationError {
    /// Why validation failed.
    pub code: ErrorCode,
    /// Common name of the offending certificate; empty if not certificate-specific.
    pub subject: String,
    /// Human-readable detail.
    pub message: String,
    /// The underlying error, if any.
    #[source]
    pub cause: Option<Arc<dyn std::error::Error + Send + Sync>>,
    /// What exactly is wrong with a rejected OCSP response, for the finer result codes
    /// of the TSL signer's status.
    pub(crate) defect: Option<crate::ocsp::ResponseDefect>,
}

impl ValidationError {
    /// A finding with `code` and `message`, not tied to a certificate.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        ValidationError {
            code,
            subject: String::new(),
            message: message.into(),
            cause: None,
            defect: None,
        }
    }

    /// Attributes the finding to the certificate with common name `subject`.
    #[must_use]
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
    }

    /// Records the underlying error.
    #[must_use]
    pub fn with_cause(mut self, cause: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.cause = Some(Arc::new(cause));
        self
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ti-pki[{}]: {}", self.code, self.message)?;
        if !self.subject.is_empty() {
            write!(f, ": {:?}", self.subject)?;
        }
        if let Some(cause) = &self.cause {
            write!(f, ": {cause}")?;
        }
        Ok(())
    }
}

/// A non-fatal observation about a validated chain. Warnings never make a
/// [`ValidationResult`](crate::validate::ValidationResult) invalid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationWarning {
    /// What was observed.
    pub code: ErrorCode,
    /// Common name of the certificate concerned; empty if not certificate-specific.
    pub subject: String,
    /// Human-readable detail.
    pub message: String,
}

impl ValidationWarning {
    /// A warning with `code` and `message`, not tied to a certificate.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        ValidationWarning {
            code,
            subject: String::new(),
            message: message.into(),
        }
    }

    /// Attributes the warning to the certificate with common name `subject`.
    #[must_use]
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
    }
}

impl fmt::Display for ValidationWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ti-pki[{}] warning: {}", self.code, self.message)?;
        if !self.subject.is_empty() {
            write!(f, ": {:?}", self.subject)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new variant does not compile here until it has a place, and fails the
    /// assertions until `ALL` holds it there.
    #[test]
    fn all_lists_every_code_once() {
        let place = |code: ErrorCode| match code {
            ErrorCode::Revoked => 0,
            ErrorCode::OcspResponseInvalid => 1,
            ErrorCode::OcspResponderUntrusted => 2,
            ErrorCode::OcspUnavailable => 3,
            ErrorCode::UnrecognizedCriticalExtension => 4,
            ErrorCode::OcspResponderNotRfc6960 => 5,
            ErrorCode::FqdnMismatch => 6,
            ErrorCode::RoleOidMissing => 7,
            ErrorCode::Expired => 8,
            ErrorCode::NotYetValid => 9,
            ErrorCode::ChainIncomplete => 10,
            ErrorCode::PolicyMismatch => 11,
            ErrorCode::SignatureInvalid => 12,
            ErrorCode::KeyUsageMismatch => 13,
            ErrorCode::KeyNotAdmissible => 14,
            ErrorCode::KeyPhasedOut => 15,
            ErrorCode::ProfileNotDetected => 16,
            ErrorCode::ProfileAmbiguous => 17,
            ErrorCode::ProfileTypeMismatch => 18,
            ErrorCode::CertTypeCaNotAuthorized => 19,
            ErrorCode::CaRevokedInTsl => 20,
            ErrorCode::CaNotInTsl => 21,
            ErrorCode::IssuedBeforeCaRevocation => 22,
            ErrorCode::RevokedAfterReferenceTime => 23,
            ErrorCode::CaExpired => 24,
            ErrorCode::OcspResponseOld => 25,
        };
        assert_eq!(ErrorCode::ALL.len(), 26);
        for (i, code) in ErrorCode::ALL.iter().enumerate() {
            assert_eq!(place(*code), i, "{code}");
        }
    }

    #[test]
    fn display_names_code_message_subject_and_cause() {
        let code_only = ValidationError::new(ErrorCode::Revoked, "msg").to_string();
        assert_eq!(code_only, "ti-pki[revoked]: msg");

        let with_subject = ValidationError::new(ErrorCode::Expired, "msg").with_subject("CN=a");
        assert_eq!(with_subject.to_string(), r#"ti-pki[expired]: msg: "CN=a""#);

        let cause = std::io::Error::other("aki mismatch");
        let with_cause = ValidationError::new(ErrorCode::ChainIncomplete, "msg").with_cause(cause);
        assert_eq!(
            with_cause.to_string(),
            "ti-pki[chain_incomplete]: msg: aki mismatch"
        );
    }

    #[test]
    fn source_exposes_the_cause() {
        use std::error::Error as _;
        let error = ValidationError::new(ErrorCode::OcspUnavailable, "down")
            .with_cause(std::io::Error::other("connection refused"));
        assert_eq!(error.source().unwrap().to_string(), "connection refused");
        assert!(
            ValidationError::new(ErrorCode::Revoked, "x")
                .source()
                .is_none()
        );
    }

    #[test]
    fn warning_display() {
        let warning =
            ValidationWarning::new(ErrorCode::KeyPhasedOut, "RSA 2048").with_subject("ee");
        assert_eq!(
            warning.to_string(),
            r#"ti-pki[key_phased_out] warning: RSA 2048: "ee""#
        );
    }
}
