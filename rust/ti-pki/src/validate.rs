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

//! The validator and its result. [`Validator::validate`] runs chain building, path
//! validation, the gemSpec_Krypt key admissibility check and the revocation check,
//! and folds every finding into one result: whether the certificate is valid, the
//! errors with an [`ErrorCode`] each, the warnings, and the built chain with each
//! certificate's position and revocation outcome.

use core::fmt;
use core::time::Duration;
use std::borrow::Cow;
use std::sync::Arc;

use const_oid::ObjectIdentifier;
use x509_cert::ext::pkix::KeyUsages;

use crate::algorithms::AlgorithmSet;
use crate::cert_type::CertificateType;
use crate::checks::{self, CertificateCheck};
use crate::error::{ErrorCode, ValidationError, ValidationWarning};
use crate::key::{KeyStatus, classify_key};
use crate::ocsp::TimeRule;
use crate::path::{PathOptions, ValidityModel, validate_path};
use crate::revocation::{
    ResponderAuthorization, RevocationChecker, RevocationFinding, RevocationMode, RevocationResult,
    RevocationStatus, apply_revocation,
};
use crate::time::Timestamp;
use crate::{Certificate, Error, TrustConfig, TrustStore, build_chain};

/// A certificate's role in a validated chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChainPosition {
    /// The end entity, the certificate the caller asked about.
    EndEntity,
    /// An intermediate CA between the end entity and the root.
    SubCa,
    /// The trusted root.
    Root,
}

impl ChainPosition {
    /// The stable string form, as in `gempki`: `end_entity`, `sub_ca`, `root`.
    pub const fn as_str(self) -> &'static str {
        match self {
            ChainPosition::EndEntity => "end_entity",
            ChainPosition::SubCa => "sub_ca",
            ChainPosition::Root => "root",
        }
    }
}

impl fmt::Display for ChainPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What validation recorded about one certificate of the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertResult {
    /// The certificate's common name.
    pub subject: String,
    /// Its role in the chain.
    pub position: ChainPosition,
    /// What its revocation source answered; `None` when revocation was not checked
    /// for this certificate or the source could not be consulted.
    pub revocation: Option<RevocationResult>,
}

/// The outcome of one validation.
///
/// `valid` is true only when every check passed; `errors` lists what made it false.
/// `warnings` are observations that did not affect the verdict. `chain`, `positions` and
/// `cert_results` are parallel: `chain[i]` sits at `positions[i]` and is detailed in
/// `cert_results[i]`.
#[derive(Clone, Debug, Default)]
pub struct ValidationResult {
    /// Whether the certificate is valid.
    pub valid: bool,
    /// The chain as built, end entity first.
    pub chain: Vec<Certificate>,
    /// The role of each chain element.
    pub positions: Vec<ChainPosition>,
    /// Why the certificate is not valid.
    pub errors: Vec<ValidationError>,
    /// Non-fatal observations.
    pub warnings: Vec<ValidationWarning>,
    /// Per-certificate detail.
    pub cert_results: Vec<CertResult>,
}

impl ValidationResult {
    /// Whether any error carries `code`, e.g. to tell revoked from expired.
    pub fn has_error(&self, code: ErrorCode) -> bool {
        self.errors.iter().any(|e| e.code == code)
    }

    /// Records `error` and marks the result invalid.
    pub fn add_error(&mut self, error: ValidationError) {
        self.errors.push(error);
        self.valid = false;
    }

    /// Whether any warning carries `code`.
    pub fn has_warning(&self, code: ErrorCode) -> bool {
        self.warnings.iter().any(|w| w.code == code)
    }
}

/// Validates end-entity certificates against a [`TrustStore`]: chain building through
/// the supplied and the store's intermediates, RFC 5280 path validation with the
/// end-entity requirements below, the gemSpec_Krypt key check and revocation.
///
/// Revocation is checked for the end entity alone, at its CA's responder (TUC_PKI_018
/// step 7). A CA's standing is its status in the verified TSL (step 5, VALID-008): in
/// accord, or revoked after the end entity was issued (VALID-003, VALID-006), which for
/// HBA and SMC-B CAs also covers those expired under the Kompromissmodell. No responder is
/// asked about a CA.
///
/// Built from a [`TrustConfig`] with [`Validator::new`] and adjusted by struct update;
/// a [`Profile`](crate::profile::Profile) fills in the end-entity requirements.
#[derive(Clone, Debug)]
pub struct Validator {
    /// The roots a chain must end in, and the TSL's intermediates.
    pub store: Arc<TrustStore>,
    /// The algorithms signatures may be verified with.
    pub algorithms: Cow<'static, AlgorithmSet>,
    /// How a non-Good revocation outcome affects the verdict.
    pub revocation: RevocationMode,
    /// Report certificates outside their validity window as warnings, not errors.
    pub allow_expired: bool,
    /// Clock skew tolerated at the edges of validity windows.
    pub max_clock_skew: Duration,
    /// Key usage bits the end entity must all have.
    pub required_key_usage: Vec<KeyUsages>,
    /// Extended key usages of which the end entity must have one; empty for none.
    pub allowed_ext_key_usages: Vec<ObjectIdentifier>,
    /// Certificate policies the end entity must all assert.
    pub required_policies: Vec<ObjectIdentifier>,
    /// Admission roles of which the end entity must assert one; empty for none.
    pub required_role_oids: Vec<ObjectIdentifier>,
    /// The host the end entity must name if its commonName names one (A_30046 (5) of
    /// C_12791), e.g. the server a TLS connection went to.
    pub expected_fqdn: Option<String>,
    /// The certificate type the end entity is validated as; its OID must be among the
    /// types the verified TSL lets the issuing CA issue (TUC_PKI_007). Without it, the
    /// type detected from the certificate is checked.
    pub cert_type: Option<CertificateType>,
    /// The types a certificate may have, from its profile: one the certificate does not show is an
    /// error, and so is showing none. Empty requires nothing.
    pub accepted_types: Vec<CertificateType>,
    /// The time rule of the end entity's fetched OCSP response, from its profile; a rule the
    /// revocation checker was given wins, and without either GS-A_5215 applies (OCSP-006).
    pub ocsp_time_rule: Option<TimeRule>,
}

impl Validator {
    /// A validator with `config`'s algorithms, revocation mode, expiry relaxation and
    /// clock skew, requiring nothing of the end entity beyond RFC 5280.
    pub fn new(config: &TrustConfig, store: Arc<TrustStore>) -> Self {
        Validator {
            store,
            algorithms: config.algorithms.clone(),
            revocation: config.revocation,
            allow_expired: config.allow_expired,
            max_clock_skew: config.max_clock_skew,
            required_key_usage: Vec::new(),
            allowed_ext_key_usages: Vec::new(),
            required_policies: Vec::new(),
            required_role_oids: Vec::new(),
            expected_fqdn: None,
            cert_type: None,
            accepted_types: Vec::new(),
            ocsp_time_rule: None,
        }
    }

    /// Requires the end entity's commonName, if it names a host, to name `fqdn`.
    #[must_use]
    pub fn with_expected_fqdn(mut self, fqdn: impl Into<String>) -> Self {
        self.expected_fqdn = Some(fqdn.into());
        self
    }

    /// Requires of the end entity what gemSpec_PKI requires of every certificate of
    /// type `t` ([`CertificateType::spec`]).
    #[must_use]
    pub fn with_type_baseline(mut self, t: CertificateType) -> Self {
        self.cert_type = Some(t);
        let spec = t.spec();
        self.required_key_usage = spec.key_usage.to_vec();
        self.allowed_ext_key_usages = spec.ext_key_usage.to_vec();
        self.required_policies = spec.policies.to_vec();
        self.required_role_oids = spec.role_oids.to_vec();
        self
    }

    /// The end-entity requirements as the checks path validation runs. The admission
    /// roles are not among them: [`validate`](Self::validate) checks them only once
    /// everything else succeeded.
    pub fn ee_checks(&self) -> Vec<CertificateCheck> {
        let mut ee_checks = Vec::new();
        if !self.required_policies.is_empty() {
            ee_checks.push(checks::certificate_policies(&self.required_policies));
        }
        if !self.required_key_usage.is_empty() {
            ee_checks.push(checks::key_usage(&self.required_key_usage));
        }
        if !self.allowed_ext_key_usages.is_empty() {
            ee_checks.push(checks::any_ext_key_usage(&self.allowed_ext_key_usages));
        }
        if let Some(fqdn) = &self.expected_fqdn {
            ee_checks.push(checks::fqdn(fqdn));
        }
        ee_checks
    }

    /// Validates `certs[0]` as the end entity at `now`, with `certs[1..]` as candidate
    /// intermediates (from a TLS handshake or an `x5c` header) besides the store's.
    /// `checker` answers the revocation questions; pass
    /// [`Unchecked`](crate::revocation::Unchecked) with
    /// [`RevocationMode::Disabled`] to validate offline.
    ///
    /// VALID-001: every policy-level failure lands in the result's errors. The required
    /// admission roles are checked last, and only for a certificate that is valid otherwise
    /// (A_30046 (4) of C_12791).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] only for an empty `certs`.
    pub async fn validate(
        &self,
        certs: &[Certificate],
        now: Timestamp,
        checker: &impl RevocationChecker,
    ) -> Result<ValidationResult, Error> {
        let Some((leaf, supplied)) = certs.split_first() else {
            return Err(Error::Malformed {
                what: "chain",
                reason: "no certificate to validate".into(),
            });
        };
        let candidates: Vec<Certificate> = supplied
            .iter()
            .chain(self.store.intermediates())
            .cloned()
            .collect();
        let chain = match build_chain(leaf, &candidates, &self.store) {
            Ok(chain) => chain,
            Err(e) => return Ok(incomplete(e.partial, e.error)),
        };
        let ee_checks = self.ee_checks();
        let model = self
            .cert_type
            .or_else(|| crate::cert_type::detect_certificate_type(leaf))
            .map_or(ValidityModel::Shell, ValidityModel::for_type);
        let mut result = validate_path(
            &chain,
            &PathOptions {
                now,
                algorithms: &self.algorithms,
                max_clock_skew: self.max_clock_skew,
                ee_checks: &ee_checks,
                model,
            },
        )?;
        if self.allow_expired {
            downgrade_validity_errors(&mut result);
        }
        self.check_accepted_type(&chain[0], &mut result);
        check_key(&chain[0], now, &mut result);
        self.check_cas_listed(&chain, &mut result);
        self.check_tsl_type(&chain, &mut result);
        self.check_ca_revoked_in_tsl(&chain, &mut result);
        // VALID-004: the address of a responder is in a certificate an attacker may have made,
        // so it is asked only about what has passed everything else.
        if result.valid {
            self.check_revocation(&chain, now, checker, &mut result)
                .await;
        }
        if result.valid
            && !self.required_role_oids.is_empty()
            && let Err(mut error) = checks::role_oid(&self.required_role_oids)(&chain[0])
        {
            if error.subject.is_empty() {
                chain[0].subject_cn().clone_into(&mut error.subject);
            }
            result.add_error(error);
        }
        Ok(result)
    }

    /// [`validate`](Self::validate) over PEM certificates, the first block the end
    /// entity.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] or [`Error::Der`] for input that does not parse,
    /// [`Error::Malformed`] if it holds no certificate.
    pub async fn validate_pem(
        &self,
        pem: &[u8],
        now: Timestamp,
        checker: &impl RevocationChecker,
    ) -> Result<ValidationResult, Error> {
        let certs = crate::parse_pem_certificates(pem)?;
        self.validate(&certs, now, checker).await
    }

    async fn check_revocation(
        &self,
        chain: &[Certificate],
        now: Timestamp,
        checker: &impl RevocationChecker,
        result: &mut ValidationResult,
    ) {
        if self.revocation == RevocationMode::Disabled {
            return;
        }
        // VALID-008: the end entity alone; the TSL has spoken for its CAs.
        let (cert, issuer) = (&chain[0], &chain[1]);
        let outcome = checker
            .check_for(cert, issuer, &self.store, self.ocsp_time_rule)
            .await;
        if let Ok(revocation) = &outcome {
            if let Some(warning) = not_rfc6960(revocation, cert, issuer) {
                result.warnings.push(warning);
            }
            if let Some(warning) = old_response(revocation, cert) {
                result.warnings.push(warning);
            }
            result.cert_results[0].revocation = Some(revocation.clone());
        }
        match apply_revocation(self.revocation, cert.subject_cn(), &outcome, now) {
            Some(RevocationFinding::Error(e)) => result.add_error(e),
            Some(RevocationFinding::Warning(w)) => result.warnings.push(w),
            None => {}
        }
    }
}

impl Validator {
    /// VALID-005: the certificate's own type against what its profile accepts. The caller's choice of profile
    /// says what is wanted; what the certificate shows decides.
    fn check_accepted_type(&self, leaf: &Certificate, result: &mut ValidationResult) {
        if self.accepted_types.is_empty() {
            return;
        }
        let detected = crate::cert_type::detect_certificate_type(leaf);
        if detected.is_some_and(|t| self.accepted_types.contains(&t)) {
            return;
        }
        let shown =
            detected.map_or_else(|| "no detectable type".to_owned(), |t| format!("type {t}"));
        result.add_error(
            ValidationError::new(
                ErrorCode::ProfileTypeMismatch,
                format!("the profile does not accept a certificate of {shown}"),
            )
            .with_subject(leaf.subject_cn()),
        );
    }

    /// VALID-006: with a verified TSL, every CA of the chain must be one it names in accord, or revoked with a
    /// time, under a root: a CA supplied with the certificate gets no standing from its signature
    /// alone (TIP1-A_2059). Without a verified TSL there is nothing to check against.
    fn check_cas_listed(&self, chain: &[Certificate], result: &mut ValidationResult) {
        if !self.store.has_tsl_types() {
            return;
        }
        for ca in &chain[1..chain.len() - 1] {
            if !self.store.intermediates().contains(ca) {
                result.add_error(
                    ValidationError::new(
                        ErrorCode::CaNotInTsl,
                        format!(
                            "the verified TSL does not name {:?} as a CA in use",
                            ca.subject_cn()
                        ),
                    )
                    .with_subject(ca.subject_cn()),
                );
            }
        }
    }

    /// VALID-003: a CA the TSL lists as revoked still vouches for the end entities it issued
    /// before its `StatusStartingTime` (gemSpec_PKI Tab_PKI_271, TUC_PKI_002 step 5:
    /// the end entity's `notBefore` against the time), not for later ones.
    fn check_ca_revoked_in_tsl(&self, chain: &[Certificate], result: &mut ValidationResult) {
        let (Some(leaf), Some(issuer)) = (chain.first(), chain.get(1)) else {
            return;
        };
        let Some(revoked) = self.store.revoked_since(issuer) else {
            return;
        };
        if leaf.not_before() < revoked {
            result.warnings.push(
                ValidationWarning::new(
                    ErrorCode::IssuedBeforeCaRevocation,
                    format!(
                        "the TSL lists {:?} as revoked since {revoked}; issued before, so treated as usual",
                        issuer.subject_cn()
                    ),
                )
                .with_subject(leaf.subject_cn()),
            );
        } else {
            result.add_error(
                ValidationError::new(
                    ErrorCode::CaRevokedInTsl,
                    format!(
                        "the TSL lists {:?} as revoked since {revoked}, and the certificate was issued at or after that",
                        issuer.subject_cn()
                    ),
                )
                .with_subject(leaf.subject_cn()),
            );
        }
    }

    /// VALID-007, TUC_PKI_007 steps 7 – 9 against the verified TSL in the store: the end entity's
    /// type OID must be among those its issuing CA's TSL entry lists, which is what makes a
    /// CA one for components, SMC-B, eGK or HBA. A CA with no types stated may issue none
    /// (step 9a: no match). Without a verified TSL nothing is checked. The TSL signer is
    /// checked by TUC_PKI_011 instead.
    fn check_tsl_type(&self, chain: &[Certificate], result: &mut ValidationResult) {
        let (Some(leaf), Some(issuer)) = (chain.first(), chain.get(1)) else {
            return;
        };
        if !self.store.has_tsl_types() {
            return;
        }
        let Some(cert_type) = self
            .cert_type
            .or_else(|| crate::cert_type::detect_certificate_type(leaf))
        else {
            return;
        };
        if cert_type == CertificateType::TslSig {
            return;
        }
        let stated = self.store.tsl_types_of(issuer).unwrap_or_default();
        if !stated.contains(&cert_type.oid()) {
            result.add_error(
                ValidationError::new(
                    ErrorCode::CertTypeCaNotAuthorized,
                    format!(
                        "the TSL does not list {cert_type} among the types {:?} may issue",
                        issuer.subject_cn()
                    ),
                )
                .with_subject(leaf.subject_cn()),
            );
        }
    }
}

/// The warning for a response whose signer only its TSL listing authorized, so the
/// deviation from RFC 6960 is visible in every result that relied on it.
fn not_rfc6960(
    revocation: &RevocationResult,
    cert: &Certificate,
    issuer: &Certificate,
) -> Option<ValidationWarning> {
    let Some(ResponderAuthorization::TslListed { tsp }) = &revocation.authorization else {
        return None;
    };
    Some(
        ValidationWarning::new(
            ErrorCode::OcspResponderNotRfc6960,
            format!(
                "OCSP responder {:?} is not RFC 6960 conform for the issuing CA {:?}; accepted \
                 as the verified TSL lists it as an OCSP service of {tsp:?} (TUC_PKI_006)",
                revocation.responder_name,
                issuer.subject_cn()
            ),
        )
        .with_subject(cert.subject_cn()),
    )
}

/// The warning for a response accepted although it was older than GS-A_5215's 37.5 s when
/// it was fetched (VALID-010), also when it is reused from a cache.
fn old_response(revocation: &RevocationResult, cert: &Certificate) -> Option<ValidationWarning> {
    if !revocation.aged || revocation.status == RevocationStatus::Unknown {
        return None;
    }
    let produced = revocation.produced_at?;
    Some(
        ValidationWarning::new(
            ErrorCode::OcspResponseOld,
            format!(
                "OCSP response produced at {produced} was {} s old when it was fetched at {}, \
                 more than the 37.5 s of GS-A_5215; accepted under a wider window",
                revocation.checked_at.0.saturating_sub(produced.0),
                revocation.checked_at
            ),
        )
        .with_subject(cert.subject_cn()),
    )
}

/// The result for a chain that reached no root: what the walk found, nothing
/// positioned as a root.
fn incomplete(partial: Vec<Certificate>, error: ValidationError) -> ValidationResult {
    let positions: Vec<ChainPosition> = (0..partial.len())
        .map(|i| {
            if i == 0 {
                ChainPosition::EndEntity
            } else {
                ChainPosition::SubCa
            }
        })
        .collect();
    ValidationResult {
        valid: false,
        cert_results: partial
            .iter()
            .zip(&positions)
            .map(|(cert, position)| CertResult {
                subject: cert.subject_cn().to_owned(),
                position: *position,
                revocation: None,
            })
            .collect(),
        chain: partial,
        positions,
        errors: vec![error],
        warnings: Vec::new(),
    }
}

fn downgrade_validity_errors(result: &mut ValidationResult) {
    let (validity, rest): (Vec<_>, Vec<_>) = result
        .errors
        .drain(..)
        .partition(|e| matches!(e.code, ErrorCode::Expired | ErrorCode::NotYetValid));
    result.errors = rest;
    result.warnings.extend(validity.into_iter().map(|e| {
        ValidationWarning::new(
            e.code,
            format!("{} (expired certificates allowed)", e.message),
        )
        .with_subject(e.subject)
    }));
    result.valid = result.errors.is_empty();
}

/// VALID-002: holds the end-entity key to gemSpec_Krypt. Only the end entity: which CAs may sign
/// is the trust store's business, and historical RSA roots must keep validating the
/// chains issued under them.
fn check_key(ee: &Certificate, now: Timestamp, result: &mut ValidationResult) {
    let (status, key) = classify_key(ee.public_key_info(), now);
    match status {
        KeyStatus::NotAdmissible => result.add_error(
            ValidationError::new(
                ErrorCode::KeyNotAdmissible,
                format!("public key {key} is not admissible for a TI certificate (gemSpec_Krypt)"),
            )
            .with_subject(ee.subject_cn()),
        ),
        KeyStatus::PhasedOut => result.warnings.push(
            ValidationWarning::new(
                ErrorCode::KeyPhasedOut,
                format!("public key {key} is past its gemSpec_Krypt admissibility date"),
            )
            .with_subject(ee.subject_cn()),
        ),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_error_matches_by_code() {
        let result = ValidationResult {
            errors: vec![ValidationError::new(ErrorCode::Expired, "expired")],
            warnings: vec![ValidationWarning::new(ErrorCode::KeyPhasedOut, "RSA 2048")],
            ..ValidationResult::default()
        };
        assert!(result.has_error(ErrorCode::Expired));
        assert!(!result.has_error(ErrorCode::Revoked));
        assert!(result.has_warning(ErrorCode::KeyPhasedOut));
        assert_eq!(ChainPosition::SubCa.to_string(), "sub_ca");
    }

    #[cfg(feature = "brainpool")]
    mod validator {
        use futures_lite::future::block_on;

        use super::*;
        use crate::revocation::Unchecked;
        use crate::testing::{TestPki, typed};

        fn validator(pki: &TestPki, revocation: RevocationMode) -> Validator {
            let config = TrustConfig {
                revocation,
                ..TrustConfig::for_anchor(pki.rca1.der().to_vec())
            };
            let store = TrustStore::new([pki.rca1.clone(), pki.rca7.clone()]);
            Validator::new(&config, Arc::new(store))
        }

        fn codes(result: &ValidationResult) -> Vec<(ErrorCode, &str)> {
            result
                .errors
                .iter()
                .map(|e| (e.code, e.subject.as_str()))
                .collect()
        }

        fn offline(validator: &Validator, certs: &[Certificate]) -> ValidationResult {
            block_on(validator.validate(certs, TestPki::NOW, &Unchecked)).unwrap()
        }

        /// Tab_PKI_271 and TUC_PKI_002 step 5: under a CA the TSL lists as revoked, an
        /// end entity issued before the CA's StatusStartingTime is treated as usual,
        /// one issued at or after it is not valid.
        #[test]
        fn valid_003_a_revoked_tsl_ca_vouches_only_for_what_it_issued_before() {
            let pki = TestPki::new();
            let issued = pki.ee_mixed.not_before();
            let store = |revoked_since| {
                Arc::new(TrustStore::new([pki.rca1.clone()]).with_intermediates(vec![
                    crate::tsl::Intermediate {
                        certificate: pki.sub_ca_mixed.clone(),
                        provider: "Test TSP".into(),
                        revoked_since,
                    },
                ]))
            };
            let run = |revoked_since| {
                let v = Validator {
                    store: store(revoked_since),
                    ..validator(&pki, RevocationMode::Disabled)
                };
                offline(&v, std::slice::from_ref(&pki.ee_mixed))
            };

            let before = run(Some(Timestamp(issued.0 + 1)));
            assert!(before.valid, "{:?}", before.errors);
            assert!(before.has_warning(ErrorCode::IssuedBeforeCaRevocation));

            for since in [issued, Timestamp(issued.0 - 1)] {
                let after = run(Some(since));
                assert_eq!(
                    codes(&after),
                    [(ErrorCode::CaRevokedInTsl, pki.ee_mixed.subject_cn())],
                    "revoked since {since}"
                );
            }

            let in_accord = run(None);
            assert!(in_accord.valid, "{:?}", in_accord.errors);
            assert!(!in_accord.has_warning(ErrorCode::IssuedBeforeCaRevocation));
        }

        /// Answers every query with "revoked at" its time.
        struct RevokedAt(Timestamp);

        impl RevocationChecker for RevokedAt {
            async fn check(
                &self,
                _: &Certificate,
                _: &Certificate,
                _: &TrustStore,
            ) -> Result<RevocationResult, ValidationError> {
                Ok(RevocationResult {
                    status: crate::revocation::RevocationStatus::Revoked,
                    revoked_at: Some(self.0),
                    reason: "keyCompromise".into(),
                    ..RevocationResult::unknown(self.0, "")
                })
            }
        }

        /// Answers good with a response its checker accepted aged, as under A_23225 50 s
        /// after producedAt, and keeps the rule the validator handed it.
        #[derive(Default)]
        struct Aged(std::sync::Mutex<Vec<Option<TimeRule>>>);

        impl RevocationChecker for Aged {
            async fn check(
                &self,
                cert: &Certificate,
                issuer: &Certificate,
                store: &TrustStore,
            ) -> Result<RevocationResult, ValidationError> {
                self.check_for(cert, issuer, store, None).await
            }

            async fn check_for(
                &self,
                _: &Certificate,
                _: &Certificate,
                _: &TrustStore,
                rule: Option<TimeRule>,
            ) -> Result<RevocationResult, ValidationError> {
                self.0.lock().unwrap().push(rule);
                Ok(RevocationResult {
                    status: crate::revocation::RevocationStatus::Good,
                    produced_at: Some(Timestamp(TestPki::NOW.0 - 50)),
                    aged: true,
                    ..RevocationResult::unknown(TestPki::NOW, "")
                })
            }
        }

        /// VALID-010, OCSP-006: the validator hands its profile's rule to the checker, and a
        /// response accepted although older than GS-A_5215's 37.5 s leaves the certificate
        /// valid with the warning `ocsp_response_old`.
        #[test]
        fn valid_010_a_response_older_than_gs_a_5215_is_valid_with_a_warning() {
            let pki = TestPki::new();
            let chain = [pki.ee_arzt.clone(), pki.sub_ca_hba.clone()];
            let v = Validator {
                ocsp_time_rule: Some(TimeRule::A23225),
                ..validator(&pki, RevocationMode::HardFail)
            };
            let checker = Aged::default();
            let result = block_on(v.validate(&chain, TestPki::NOW, &checker)).unwrap();
            assert!(result.valid, "{:?}", result.errors);
            assert!(
                result.has_warning(ErrorCode::OcspResponseOld),
                "{:?}",
                result.warnings
            );
            assert_eq!(*checker.0.lock().unwrap(), [Some(TimeRule::A23225)]);
        }

        /// TUC_PKI_006 8a and 8b through the validator: a chain validated for a time
        /// before the end entity's revocation is valid with a warning, one at or after it
        /// is revoked.
        #[test]
        fn tuc_pki_006_revocation_is_judged_at_the_reference_time() {
            let pki = TestPki::new();
            let chain = [pki.ee_arzt.clone(), pki.sub_ca_hba.clone()];
            let v = validator(&pki, RevocationMode::HardFail);
            let at = TestPki::NOW;
            let check =
                |revoked: Timestamp| block_on(v.validate(&chain, at, &RevokedAt(revoked))).unwrap();

            let later = check(Timestamp(at.0 + 1));
            assert!(later.valid, "{:?}", later.errors);
            assert!(later.has_warning(ErrorCode::RevokedAfterReferenceTime));

            for revoked in [at, Timestamp(at.0 - 1)] {
                assert_eq!(
                    codes(&check(revoked)),
                    [(ErrorCode::Revoked, "Dr. Arzt TEST-ONLY")],
                    "revoked at {revoked}"
                );
            }
        }

        /// gemKPT_PKI_TIP 2.4: the end entity's type picks the validity model. Under a
        /// CA that has expired since it issued them, an SMC-B's and an HBA's certificate
        /// are valid with a warning (Kompromissmodell), a component's is not (shell
        /// model).
        #[test]
        fn path_003_the_validity_model_follows_the_certificate_type() {
            let pki = TestPki::new();
            let v = Validator {
                store: Arc::new(TrustStore::new([pki.rca1.clone()]).with_intermediates(vec![
                    crate::tsl::Intermediate {
                        certificate: pki.sub_ca_short.clone(),
                        provider: "Test TSP".into(),
                        revoked_since: None,
                    },
                ])),
                ..validator(&pki, RevocationMode::Disabled)
            };
            let at = |ee: &Certificate| {
                block_on(v.validate(std::slice::from_ref(ee), TestPki::AFTER_SHORT, &Unchecked))
                    .unwrap()
            };
            for ee in [&pki.ee_short_hci_aut, &pki.ee_short_hp_aut] {
                let result = at(ee);
                assert!(!result.has_error(ErrorCode::Expired), "{:?}", result.errors);
                assert!(
                    result.has_warning(ErrorCode::CaExpired),
                    "{:?}",
                    result.warnings
                );
            }
            let component = at(&pki.ee_short_fd_tls_s);
            assert!(
                component.has_error(ErrorCode::Expired),
                "{:?}",
                component.errors
            );
            assert!(!component.has_warning(ErrorCode::CaExpired));
        }

        #[test]
        fn offline_validation_with_the_stores_intermediates() {
            let pki = TestPki::new();
            let mut v = validator(&pki, RevocationMode::Disabled);
            let alone = offline(&v, std::slice::from_ref(&pki.ee_arzt));
            assert_eq!(
                codes(&alone),
                [(ErrorCode::ChainIncomplete, "Dr. Arzt TEST-ONLY")]
            );
            assert_eq!(alone.positions, [ChainPosition::EndEntity]);

            v.store = Arc::new(TrustStore::new([pki.rca1.clone()]).with_intermediates(vec![
                crate::tsl::Intermediate {
                    certificate: pki.sub_ca_hba.clone(),
                    provider: "Test TSP".into(),
                    revoked_since: None,
                },
            ]));
            let result = offline(&v, std::slice::from_ref(&pki.ee_arzt));
            assert!(result.valid, "{:?}", result.errors);
            assert_eq!(result.chain.len(), 3);
            assert!(result.cert_results.iter().all(|c| c.revocation.is_none()));
        }

        #[test]
        fn a_missing_checker_fails_closed() {
            let pki = TestPki::new();
            let chain = [pki.ee_arzt.clone(), pki.sub_ca_hba.clone()];
            let hard = offline(&validator(&pki, RevocationMode::HardFail), &chain);
            assert_eq!(
                codes(&hard),
                [(ErrorCode::OcspUnavailable, "Dr. Arzt TEST-ONLY")]
            );
            let soft = offline(&validator(&pki, RevocationMode::SoftFail), &chain);
            assert!(soft.valid);
            assert_eq!(soft.warnings.len(), 1);
        }

        /// A_30046 (5): a host named in the commonName must be the expected one.
        #[test]
        fn a_30046_expected_fqdn() {
            let pki = TestPki::new();
            let chain = [pki.ee_zeta.clone(), pki.sub_ca_komp.clone()];
            let v = validator(&pki, RevocationMode::Disabled);
            let right = v.clone().with_expected_fqdn("zeta.ti-dienste.de");
            assert!(offline(&right, &chain).valid);
            let wrong = v.with_expected_fqdn("popp.ti-dienste.de");
            assert_eq!(
                codes(&offline(&wrong, &chain)),
                [(ErrorCode::FqdnMismatch, "zeta.ti-dienste.de TEST-ONLY")]
            );
        }

        /// VALID-001: the roles last, only for a certificate valid otherwise; VALID-002: the
        /// end entity's key; PATH-002: its expiry.
        #[test]
        fn valid_001_expiry_key_and_baseline_findings() {
            let pki = TestPki::new();
            let v = validator(&pki, RevocationMode::Disabled);
            let expired = [pki.ee_expired.clone(), pki.sub_ca_hba.clone()];
            assert_eq!(
                codes(&offline(&v, &expired)),
                [(ErrorCode::Expired, "EE-Expired TEST-ONLY")]
            );
            let allowed = Validator {
                allow_expired: true,
                ..v.clone()
            };
            let result = offline(&allowed, &expired);
            assert!(result.valid);
            assert!(result.has_warning(ErrorCode::Expired));

            assert_eq!(
                codes(&offline(&v, std::slice::from_ref(&pki.ee_p521))),
                [(ErrorCode::KeyNotAdmissible, "P-521 TEST-ONLY")]
            );

            let hci = v.clone().with_type_baseline(CertificateType::HciAut);
            let typed_ok = offline(&hci, &[typed("type-hci-aut"), pki.sub_ca_komp.clone()]);
            assert!(typed_ok.valid, "{:?}", typed_ok.errors);
            let wrong = offline(&hci, &[typed("type-hp-aut"), pki.sub_ca_komp.clone()]);
            assert!(wrong.has_error(ErrorCode::PolicyMismatch));
            assert!(
                !wrong.has_error(ErrorCode::RoleOidMissing),
                "roles are checked only for an otherwise valid certificate"
            );
            let other_role = offline(
                &hci,
                &[typed("role-hci-aut-kim-anbieter"), pki.sub_ca_komp.clone()],
            );
            assert!(other_role.valid, "{:?}", other_role.errors);
            let roleless = Validator {
                required_role_oids: vec![crate::oid::PROF_VERSICHERTER],
                ..hci.clone()
            };
            let missing = offline(&roleless, &[typed("type-hci-aut"), pki.sub_ca_komp.clone()]);
            assert_eq!(
                codes(&missing),
                [(ErrorCode::RoleOidMissing, "type-hci-aut TEST-ONLY")]
            );
        }

        /// A checker that notes whom it was asked about, and says good.
        struct Noting(std::sync::Mutex<Vec<String>>);

        impl RevocationChecker for Noting {
            async fn check(
                &self,
                cert: &Certificate,
                _: &Certificate,
                _: &TrustStore,
            ) -> Result<RevocationResult, ValidationError> {
                self.0.lock().unwrap().push(cert.subject_cn().to_owned());
                let mut result = RevocationResult::unknown(TestPki::NOW, "");
                result.status = crate::revocation::RevocationStatus::Good;
                Ok(result)
            }
        }

        /// The address of a responder is in a certificate an attacker may have made, so it is asked
        /// only once everything else has passed.
        #[test]
        fn valid_004_no_responder_is_asked_for_a_certificate_that_failed() {
            let pki = TestPki::new();
            let noting = Noting(std::sync::Mutex::default());
            let expired =
                futures_lite::future::block_on(validator(&pki, RevocationMode::HardFail).validate(
                    &[pki.ee_arzt.clone(), pki.sub_ca_hba.clone()],
                    Timestamp(TestPki::NOW.0 + 10 * 366 * 86_400),
                    &noting,
                ))
                .unwrap();
            assert!(!expired.valid);
            assert!(noting.0.lock().unwrap().is_empty());

            let valid =
                futures_lite::future::block_on(validator(&pki, RevocationMode::HardFail).validate(
                    &[pki.ee_arzt.clone(), pki.sub_ca_hba.clone()],
                    TestPki::NOW,
                    &noting,
                ))
                .unwrap();
            assert!(valid.valid, "{:?}", valid.errors);
            assert_eq!(noting.0.lock().unwrap().len(), 1);
        }

        /// A CA supplied with the certificate, signed by a root, that a verified TSL does not name.
        #[test]
        fn valid_006_a_ca_the_verified_tsl_does_not_name_gives_no_standing() {
            let pki = TestPki::new();
            let chain = [typed("type-hci-aut"), pki.sub_ca_komp.clone()];
            let unlisted = Validator {
                store: Arc::new(
                    TrustStore::new([pki.rca1.clone(), pki.rca7.clone()]).with_ca_types(vec![(
                        pki.sub_ca_komp.clone(),
                        vec![crate::oid::CERT_TYPE_SMC_B_AUT],
                    )]),
                ),
                ..validator(&pki, RevocationMode::Disabled)
            };
            assert_eq!(
                codes(&offline(&unlisted, &chain)),
                [(ErrorCode::CaNotInTsl, "GEM.SubCA-Komp TEST-ONLY")]
            );
            // Without a verified TSL there is nothing to check against.
            let no_list = validator(&pki, RevocationMode::Disabled);
            assert!(offline(&no_list, &chain).valid);
        }

        /// A profile accepts what the certificate shows, whatever the caller wanted of it.
        #[test]
        fn valid_005_a_profile_refuses_a_type_it_does_not_accept() {
            let pki = TestPki::new();
            let store = Arc::new(TrustStore::new([pki.rca1.clone(), pki.rca7.clone()]));
            let config = TrustConfig {
                revocation: RevocationMode::Disabled,
                ..TrustConfig::for_anchor(pki.rca1.der().to_vec())
            };
            let chain = [typed("type-hci-aut"), pki.sub_ca_komp.clone()];
            let as_hci = crate::profile::HCI_AUT.validator(
                &config,
                Arc::clone(&store),
                CertificateType::HciAut,
            );
            assert!(
                offline(&as_hci, &chain).valid,
                "{:?}",
                offline(&as_hci, &chain).errors
            );
            for profile in [
                &crate::profile::FD_TLS_S,
                &crate::profile::TSL_SIG,
                &crate::profile::IDPD_SIG,
            ] {
                let validator =
                    profile.validator(&config, Arc::clone(&store), CertificateType::HciAut);
                assert!(
                    offline(&validator, &chain).has_error(ErrorCode::ProfileTypeMismatch),
                    "{profile}"
                );
            }
            // A type named by the caller does not change what the certificate shows.
            let named = crate::profile::IDPD_SIG.validator(&config, store, CertificateType::FdSig);
            assert!(offline(&named, &chain).has_error(ErrorCode::ProfileTypeMismatch));
        }

        /// TUC_PKI_007: the verified TSL must list the end entity's type for its CA.
        #[test]
        fn valid_007_the_tsl_states_the_types_a_ca_may_issue() {
            let pki = TestPki::new();
            let chain = [typed("type-hci-aut"), pki.sub_ca_komp.clone()];
            let with_types = |types: Vec<ObjectIdentifier>| Validator {
                store: Arc::new(
                    TrustStore::new([pki.rca1.clone(), pki.rca7.clone()])
                        .with_intermediates(vec![crate::tsl::Intermediate {
                            certificate: pki.sub_ca_komp.clone(),
                            provider: "TSP".to_owned(),
                            revoked_since: None,
                        }])
                        .with_ca_types(vec![(pki.sub_ca_komp.clone(), types)]),
                ),
                ..validator(&pki, RevocationMode::Disabled)
                    .with_type_baseline(CertificateType::HciAut)
            };

            let listed = offline(&with_types(vec![crate::oid::CERT_TYPE_SMC_B_AUT]), &chain);
            assert!(listed.valid, "{:?}", listed.errors);
            assert!(listed.warnings.is_empty(), "{:?}", listed.warnings);

            let other = offline(&with_types(vec![crate::oid::CERT_TYPE_FD_SIG]), &chain);
            assert_eq!(
                codes(&other),
                [(ErrorCode::CertTypeCaNotAuthorized, "type-hci-aut TEST-ONLY")]
            );

            // A CA the TSL states no types for may issue none: there is nothing to match (step 9a).
            assert_eq!(
                codes(&offline(&with_types(Vec::new()), &chain)),
                [(ErrorCode::CertTypeCaNotAuthorized, "type-hci-aut TEST-ONLY")]
            );

            // Without a verified TSL there is nothing to check against.
            let hci = validator(&pki, RevocationMode::Disabled)
                .with_type_baseline(CertificateType::HciAut);
            let none = offline(&hci, &chain);
            assert!(
                none.valid && none.warnings.is_empty(),
                "{:?}",
                none.warnings
            );

            // Without a profile, the detected type is the one checked.
            let detected = Validator {
                store: with_types(vec![crate::oid::CERT_TYPE_FD_SIG]).store,
                ..validator(&pki, RevocationMode::Disabled)
            };
            assert!(offline(&detected, &chain).has_error(ErrorCode::CertTypeCaNotAuthorized));
        }

        #[test]
        fn empty_input_and_pem() {
            let pki = TestPki::new();
            let v = validator(&pki, RevocationMode::Disabled);
            assert!(matches!(
                block_on(v.validate(&[], TestPki::NOW, &Unchecked)),
                Err(Error::Malformed { .. })
            ));
            let pem = include_str!("../tests/pki/ee-zeta.pem").to_owned()
                + include_str!("../tests/pki/sub-ca-komp.pem");
            let result =
                block_on(v.validate_pem(pem.as_bytes(), TestPki::NOW, &Unchecked)).unwrap();
            assert!(result.valid, "{:?}", result.errors);
        }

        /// VALID-008 through the checker: only the end entity's responder is asked, the
        /// CA's standing is the TSL's; OCSP-001: a responder only the TSL lists is accepted
        /// with a warning.
        #[cfg(feature = "load")]
        #[test]
        fn valid_008_ocsp_for_the_end_entity_alone() {
            use crate::load::MockTransport;
            use crate::ocsp::OcspChecker;
            use crate::revocation::RevocationStatus;

            let pki = TestPki::new();
            let config = TrustConfig::for_anchor(pki.rca1.der().to_vec());
            let good = include_bytes!("../tests/pki/ocsp/good.der").to_vec();
            let revoked = include_bytes!("../tests/pki/ocsp/revoked.der").to_vec();
            let check = |ee: &Certificate, script: Vec<Vec<u8>>| {
                let transport = MockTransport::posting(script.into_iter().map(Ok));
                let checker = OcspChecker::new(&config, &transport, || TestPki::NOW)
                    .with_responder_url("http://ocsp.test/");
                let v = validator(&pki, RevocationMode::HardFail);
                let certs = [ee.clone(), pki.sub_ca_hba.clone()];
                let result = block_on(v.validate(&certs, TestPki::NOW, &checker)).unwrap();
                let posts: Vec<Vec<u8>> = transport.posts().into_iter().map(|p| p.1).collect();
                (result, posts)
            };

            let (result, posts) = check(&pki.ee_arzt, vec![good]);
            assert!(result.valid, "{:?}", result.errors);
            assert_eq!(posts, [crate::ocsp::request(&pki.ee_arzt, &pki.sub_ca_hba)]);
            let statuses: Vec<_> = result
                .cert_results
                .iter()
                .map(|c| c.revocation.as_ref().map(|r| r.status))
                .collect();
            assert_eq!(statuses, [Some(RevocationStatus::Good), None, None]);
            assert!(result.warnings.is_empty(), "{:?}", result.warnings);

            let (result, _) = check(&pki.ee_revoked, vec![revoked]);
            assert_eq!(
                codes(&result),
                [(ErrorCode::Revoked, "EE-Revoked TEST-ONLY")]
            );

            let foreign = include_bytes!("../tests/pki/ocsp/foreign-responder.der").to_vec();
            let responder = crate::parse_pem_certificates(
                include_str!("../tests/pki/ocsp-signer-komp.pem").as_bytes(),
            )
            .unwrap()
            .remove(0);
            let intermediate = |ca: &Certificate| crate::tsl::Intermediate {
                certificate: ca.clone(),
                provider: "TSP A".into(),
                revoked_since: None,
            };
            let store =
                TrustStore::new([pki.rca1.clone(), pki.rca7.clone()]).with_intermediates(vec![
                    intermediate(&pki.sub_ca_hba),
                    intermediate(&pki.sub_ca_komp),
                ]);
            let validate = |store: TrustStore| {
                let transport = MockTransport::posting([Ok(foreign.clone())]);
                let checker = OcspChecker::new(&config, &transport, || TestPki::NOW)
                    .with_responder_url("http://ocsp.test/");
                let v = Validator {
                    store: Arc::new(store),
                    ..validator(&pki, RevocationMode::HardFail)
                };
                block_on(v.validate(std::slice::from_ref(&pki.ee_arzt), TestPki::NOW, &checker))
                    .unwrap()
            };
            let unlisted = validate(store.clone());
            assert_eq!(
                codes(&unlisted),
                [(ErrorCode::OcspResponderUntrusted, "Dr. Arzt TEST-ONLY")]
            );
            let listed =
                validate(store.with_listed_responders(vec![(responder, "TSP B".to_owned())]));
            assert!(listed.valid, "{:?}", listed.errors);
            let warnings: Vec<String> = listed.warnings.iter().map(ToString::to_string).collect();
            assert_eq!(
                warnings,
                [
                    "ti-pki[ocsp_responder_not_rfc6960] warning: OCSP responder \
                     \"SubCA-Komp OCSP-Signer TEST-ONLY\" is not RFC 6960 conform for the \
                     issuing CA \"GEM.SubCA-HBA TEST-ONLY\"; accepted as the verified TSL \
                     lists it as an OCSP service of \"TSP B\" (TUC_PKI_006): \
                     \"Dr. Arzt TEST-ONLY\""
                ]
            );
        }

        /// State behind an `Rc`, neither `Send` nor `Sync`, as a browser host over JS
        /// fetch holds it.
        #[cfg(feature = "load")]
        struct Local<T>(std::rc::Rc<T>);

        #[cfg(feature = "load")]
        impl crate::load::Transport for Local<crate::load::MockTransport> {
            async fn get(
                &self,
                req: &crate::load::ArtifactRequest<'_>,
            ) -> Result<crate::load::ArtifactResponse, crate::load::TransportError> {
                self.0.get(req).await
            }

            async fn post(
                &self,
                req: &crate::load::PostRequest<'_>,
            ) -> Result<Vec<u8>, crate::load::TransportError> {
                self.0.post(req).await
            }
        }

        #[cfg(feature = "load")]
        impl crate::load::CacheStore for Local<crate::load::MemoryCacheStore> {
            async fn get(
                &self,
                key: &str,
            ) -> Result<Option<crate::load::CacheEntry>, crate::load::CacheError> {
                self.0.get(key).await
            }

            async fn put(
                &self,
                key: &str,
                entry: &crate::load::CacheEntry,
            ) -> Result<(), crate::load::CacheError> {
                self.0.put(key, entry).await
            }
        }

        /// The transport, the store and the revocation checker carry no `Send` bound so
        /// that a browser host can implement them; neither validation nor the OCSP checker
        /// may ask for one.
        #[cfg(feature = "load")]
        #[test]
        fn a_transport_store_and_checker_that_are_not_send_drive_validation() {
            use std::rc::Rc;

            use crate::load::{MemoryCacheStore, MockTransport};
            use crate::ocsp::OcspChecker;

            let pki = TestPki::new();
            let config = TrustConfig::for_anchor(pki.rca1.der().to_vec());
            let transport = Rc::new(MockTransport::posting([Ok(include_bytes!(
                "../tests/pki/ocsp/good.der"
            )
            .to_vec())]));
            let store = Rc::new(MemoryCacheStore::new());
            let checker = |transport: &Rc<MockTransport>| {
                OcspChecker::new(&config, Local(Rc::clone(transport)), || TestPki::NOW)
                    .with_responder_url("http://ocsp.test/")
                    .with_store(Local(Rc::clone(&store)))
            };
            let certs = [pki.ee_arzt.clone(), pki.sub_ca_hba.clone()];
            let v = validator(&pki, RevocationMode::HardFail);
            let result = block_on(v.validate(&certs, TestPki::NOW, &checker(&transport))).unwrap();
            assert!(result.valid, "{:?}", result.errors);
            assert_eq!(transport.posts().len(), 1);

            // Another checker over the same store: the responses come from the store.
            let silent = Rc::new(MockTransport::posting([]));
            let result = block_on(v.validate(&certs, TestPki::NOW, &checker(&silent))).unwrap();
            assert!(result.valid, "{:?}", result.errors);
            assert_eq!(silent.posts().len(), 0);
        }
    }
}
