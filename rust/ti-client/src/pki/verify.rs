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

//! A certificate validated the way a relying party would: the chain to the TI roots
//! through the TSL's CAs, under a profile, with OCSP. Offline, cached or embedded trust
//! material is used and revocation is skipped, and the result says so rather than
//! passing silently.

use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use ti_pki::ocsp::{OcspChecker, TimeRule};
use ti_pki::profile::{self, SelectReason};
use ti_pki::revocation::{ResponderAuthorization, RevocationMode, RevocationResult, Unchecked};
use ti_pki::trustdomain::detect_trust_domain;
use ti_pki::{
    Certificate, ChainPosition, Env, Tier, Timestamp, TrustConfig, TrustStore, ValidationResult,
    Validator, detect_certificate_type,
};

use super::inspect::{self, CertificateInfo};
use crate::block_on;
use crate::client::Client;
use crate::error::Error;
use crate::files::Dirs;
use crate::input::Loaded;
use crate::probe::TlsProfile;
use crate::trust::{Session, TrustInfo, Warning};

/// The profile to validate under.
#[derive(Clone, Copy, Debug)]
pub enum ProfileChoice {
    /// The one the end entity's type and roles select, else the chain only.
    Auto,
    /// None: the chain only.
    ChainOnly,
    /// This one, whatever the certificate says.
    Forced(&'static profile::Profile),
}

/// What to validate, and how.
#[derive(Clone, Debug)]
pub struct Request {
    /// Where the certificates came from, e.g. the file or `host:port`.
    pub source: String,
    /// The end entity first, then any certificates that may help build its chain.
    pub certificates: Vec<Certificate>,
    /// The environment; `None` asks the certificates ([`environment`]).
    pub env: Option<Env>,
    /// The instant to validate at; `None` is now.
    pub at: Option<Timestamp>,
    /// No request is made: cached or embedded trust material, no OCSP.
    pub offline: bool,
    /// Validated as a client without brainpool would.
    pub nist_only: bool,
    /// The profile.
    pub profile: ProfileChoice,
    /// The name a server's certificate must carry.
    pub expected_fqdn: Option<String>,
    /// Where every OCSP request of the chain goes instead of each certificate's responder.
    pub ocsp_responder: Option<String>,
    /// How old an OCSP response may be; the rule's default when `None`.
    pub ocsp_max_age: Option<Duration>,
    /// The rule OCSP responses are judged by; the profile's when `None` (OCSP-006).
    pub ocsp_time_rule: Option<TimeRule>,
    /// TUC_PKI_018's revocation parameters as the caller sets them.
    pub ocsp_check: OcspCheck,
}

/// TUC_PKI_018's revocation parameters for one check. They are the caller's: they hold
/// over the profile's mode and in production too, and the result names the mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OcspCheck {
    /// The profile's mode.
    #[default]
    AsProfile,
    /// TOLERATE_OCSP_FAILURE: a check that could not be carried out is a warning.
    TolerateFailure,
    /// The offline mode (6a): no status is asked, while trust material is still fetched.
    Skip,
}

/// Whether the reference time is now or given: OCSP still answers for the time of the
/// query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reference {
    /// Now.
    Now,
    /// A time the caller gave.
    Given,
}

/// The outcome of [`verify`].
#[derive(Serialize)]
pub struct Verification {
    /// [`Request::source`].
    pub source: String,
    /// The verdict.
    pub valid: bool,
    /// The environment validated in, or [`NO_ENVIRONMENT`].
    pub environment: EnvironmentInfo,
    /// The instant validated at, RFC 3339.
    pub at: String,
    /// [`Verification::at`] as a timestamp.
    #[serde(skip)]
    pub at_ts: Timestamp,
    /// Whether [`Verification::at`] is now or was given.
    #[serde(skip)]
    pub reference: Reference,
    /// The end entity's gemSpec_PKI type, e.g. `C.HCI.AUT`.
    pub certificate_type: Option<String>,
    /// The profile validated under.
    pub profile: ProfileInfo,
    /// The trust material; `None` when the certificates show no TI environment to
    /// load it for.
    pub trust: Option<TrustInfo>,
    /// False offline or with revocation disabled; the verdict then says nothing about
    /// revocation.
    pub revocation_checked: bool,
    /// `hard-fail`, `soft-fail` or `disabled`.
    pub revocation_mode: &'static str,
    /// TLS certificates of downloads were not checked ([`crate::Net::insecure`]).
    pub insecure_transport: bool,
    /// The OCSP settings given; absent with the defaults.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ocsp: Option<OcspSettings>,
    /// The chain, end entity first.
    pub chain: Vec<ChainEntry>,
    /// What made the certificate invalid.
    pub errors: Vec<Finding>,
    /// What did not affect the verdict.
    pub warnings: Vec<Finding>,
    /// The end entity as [`inspect`] describes it, at the instant validated at.
    #[serde(skip)]
    pub details: CertificateInfo,
    /// ti-pki's result, for a view of the chain.
    #[serde(skip)]
    pub result: ValidationResult,
}

/// The environment validated in.
#[derive(Serialize)]
pub struct EnvironmentInfo {
    /// E.g. `ref`.
    pub name: &'static str,
    /// Whether it is production.
    pub production: bool,
    /// How it was detected; absent when it was given.
    pub detection: Option<Detection>,
}

/// How the environment was told from the certificates.
#[derive(Serialize)]
pub struct Detection {
    /// The method that decided, e.g. `markers`.
    pub method: &'static str,
    /// What it found, for humans.
    pub detail: String,
}

/// The profile validated under.
#[derive(Serialize)]
pub struct ProfileInfo {
    /// The profile validated against; `None` checks the chain only.
    pub name: Option<&'static str>,
    /// `cert`, `default`, `forced`, `ambiguous`, `none` or `disabled`.
    pub reason: &'static str,
    /// Why, for humans; may be empty.
    pub detail: String,
}

/// OCSP settings other than the defaults.
#[derive(Serialize)]
pub struct OcspSettings {
    /// Where every request of the chain went; absent: each certificate's own responder.
    pub responder_url: Option<String>,
    /// The rule responses were judged by: `GS-A_5215` or `A_23225`.
    pub time_rule: &'static str,
    /// How old a response may be.
    pub max_response_age_ms: u64,
}

/// A certificate of the chain.
#[derive(Serialize)]
pub struct ChainEntry {
    /// Its place: `end_entity`, `sub_ca`, `root`, ….
    pub position: &'static str,
    /// Its subject.
    pub subject: String,
    /// Its subject's common name.
    pub common_name: String,
    /// Its `notAfter`, RFC 3339.
    pub not_after: String,
    /// Its key in words, the curve or the RSA modulus' bits: `ECDSA brainpoolP256r1`,
    /// `RSA 2048`.
    pub key: String,
    /// What OCSP said; only the end entity's responder is asked, so absent for the CAs,
    /// and offline or when not reached.
    pub revocation: Option<RevocationEntry>,
    /// The certificate.
    pub pem: String,
}

/// What OCSP said of a certificate.
#[derive(Serialize)]
pub struct RevocationEntry {
    /// `good`, `revoked` or `unknown`.
    pub status: &'static str,
    /// Revocation reason, or why the status is unknown.
    pub reason: String,
    /// The responder asked.
    pub responder_url: String,
    /// Common name of the response's signer.
    pub responder: String,
    /// `issuer`, `delegate` or `tsl_listed`; absent without a verified response.
    pub authorization: Option<&'static str>,
    /// The response's `producedAt`.
    pub produced_at: Option<String>,
    /// When the certificate was revoked.
    pub revoked_at: Option<String>,
    /// The response came from the cache (an earlier run, within the hour and its
    /// `nextUpdate`) and was verified again, not asked for now.
    pub cached: bool,
}

/// The warning code of a verdict reached without asking for the revocation status:
/// offline or with [`OcspCheck::Skip`].
pub const REVOCATION_NOT_CHECKED: &str = "revocation_not_checked";

/// An error or warning of the validation.
#[derive(Serialize)]
pub struct Finding {
    /// Its stable code, e.g. `chain_incomplete`.
    pub code: String,
    /// Common name of the certificate concerned; empty when not tied to one.
    pub subject: String,
    /// What it means, for humans.
    pub message: String,
}

/// TUC_PKI_018 6a: a verdict without a status query is valid only as far as the caller
/// accepts not knowing about revocation, so it says so as a finding.
fn revocation_not_checked(request: &Request, ee: &Certificate) -> Option<Finding> {
    let message = if request.offline {
        "offline: no OCSP query was made, the revocation status is unknown"
    } else if request.ocsp_check == OcspCheck::Skip {
        "OCSP skipped at request: no query was made, the revocation status is unknown"
    } else {
        return None;
    };
    Some(Finding {
        code: REVOCATION_NOT_CHECKED.into(),
        subject: ee.subject_cn().to_owned(),
        message: message.into(),
    })
}

/// Validates `request.certificates` in `request.env` (or the one they show) against
/// trust material loaded through a session over `client` and `dirs`; `warn` hears what the
/// session tells as it opens. The client's observer hears which trust material was used.
/// Certificates that show no TI environment get a report, not an error: invalid, with
/// [`OUTSIDE_TI`] and no trust material.
///
/// # Errors
///
/// The errors of [`Session::new`] and [`Session::load_env`]; [`Error::Certificate`]
/// when the chain cannot be validated at all.
pub fn verify(
    client: &Client,
    dirs: &Dirs,
    request: &Request,
    warn: impl Fn(Warning),
) -> Result<Verification, Error> {
    let certs = &request.certificates;
    let at = request.at.unwrap_or_else(Timestamp::now);
    let (env, detection) = match environment(request.env, certs, at) {
        Ok(found) => found,
        Err(Error::EnvironmentUndetected(_)) => return Ok(outside_ti(request, at)),
        Err(error) => return Err(error),
    };
    let session = Session::new(client, dirs, request.offline, warn)?;
    let (config, material) = session.load_env(env, request.nist_only, request.at)?;
    session.observe(format_args!(
        "{env}: {} roots, {} TSL CAs from {}",
        material.info.roots, material.info.intermediates, material.info.source
    ));

    let mut warnings = Vec::new();
    let (mut validator, profile) = validator(
        request.profile,
        &config,
        material.store,
        &certs[0],
        &mut warnings,
    );
    validator.expected_fqdn.clone_from(&request.expected_fqdn);
    let validated = block_on(async {
        if let Some(transport) = session.transport() {
            let mut checker =
                OcspChecker::new(&config, transport, Timestamp::now).with_store(session.store());
            if let Some(url) = &request.ocsp_responder {
                checker = checker.with_responder_url(url.clone());
            }
            if let Some(age) = request.ocsp_max_age {
                checker = checker.with_max_response_age(age);
            }
            if let Some(rule) = request.ocsp_time_rule {
                checker = checker.with_time_rule(rule);
            }
            // TUC_PKI_018's parameters are the caller's, set after the profile: a
            // profile only tightens the configured mode, the call may loosen it, and the
            // result states the mode it ran under.
            match request.ocsp_check {
                OcspCheck::Skip => {
                    validator.revocation = RevocationMode::Disabled;
                    return validator.validate(certs, at, &Unchecked).await;
                }
                OcspCheck::TolerateFailure if validator.revocation == RevocationMode::HardFail => {
                    validator.revocation = RevocationMode::SoftFail;
                }
                OcspCheck::TolerateFailure | OcspCheck::AsProfile => {}
            }
            validator.validate(certs, at, &checker).await
        } else {
            // No OCSP offline. Set here, after the profile: config.validate rejects
            // Disabled under Prod, so this is the one place the relaxation happens, and
            // the result states it.
            validator.revocation = RevocationMode::Disabled;
            validator.validate(certs, at, &Unchecked).await
        }
    });
    let result = validated.map_err(|source| Error::Certificate {
        source_name: request.source.clone(),
        source,
    })?;

    let details = inspect::describe(&Loaded::without_key(certs[0].clone()), at);
    warnings.extend(result.warnings.iter().map(|w| Finding {
        code: w.code.to_string(),
        subject: w.subject.clone(),
        message: w.message.clone(),
    }));
    warnings.extend(revocation_not_checked(request, &certs[0]));
    Ok(Verification {
        source: request.source.clone(),
        valid: result.valid,
        environment: EnvironmentInfo {
            name: env.as_str(),
            production: env.is_prod(),
            detection,
        },
        at: at.to_string(),
        at_ts: at,
        reference: reference(request),
        certificate_type: detect_certificate_type(&certs[0]).map(|t| t.to_string()),
        profile,
        trust: Some(material.info),
        revocation_checked: !request.offline && validator.revocation != RevocationMode::Disabled,
        revocation_mode: mode_name(validator.revocation),
        insecure_transport: session.insecure,
        ocsp: ocsp_settings(request, validator.ocsp_time_rule),
        chain: chain(&result),
        errors: result
            .errors
            .iter()
            .map(|e| Finding {
                code: e.code.to_string(),
                subject: e.subject.clone(),
                message: e.message.clone(),
            })
            .collect(),
        warnings,
        details,
        result,
    })
}

/// The code of the error a certificate outside every TI environment gets.
pub const OUTSIDE_TI: &str = "environment_undetected";

/// The report for certificates that show no TI environment: no embedded root, no chain
/// to one, no marker. No trust material is loaded, as there is no environment to load it
/// for; the end entity is invalid against TI trust, and `--env` checks it against one.
fn outside_ti(request: &Request, at: Timestamp) -> Verification {
    let leaf = request.certificates[0].clone();
    let subject = leaf.subject_cn().to_owned();
    let result = ValidationResult {
        valid: false,
        chain: vec![leaf.clone()],
        positions: vec![ChainPosition::EndEntity],
        ..ValidationResult::default()
    };
    Verification {
        source: request.source.clone(),
        valid: false,
        environment: EnvironmentInfo {
            name: NO_ENVIRONMENT,
            production: false,
            detection: Some(Detection {
                method: NO_ENVIRONMENT,
                detail: "no TI root, chain or marker".into(),
            }),
        },
        at: at.to_string(),
        at_ts: at,
        reference: reference(request),
        certificate_type: detect_certificate_type(&leaf).map(|t| t.to_string()),
        profile: ProfileInfo {
            name: None,
            reason: "none",
            detail: "no TI environment".into(),
        },
        trust: None,
        revocation_checked: false,
        revocation_mode: mode_name(RevocationMode::Disabled),
        insecure_transport: false,
        ocsp: ocsp_settings(request, None),
        chain: chain(&result),
        errors: vec![Finding {
            code: OUTSIDE_TI.into(),
            subject,
            message: "no chain to a root of any TI environment".into(),
        }],
        warnings: Vec::new(),
        // Outside every TI environment: a TI type alone makes it a TI certificate.
        details: {
            let rule = inspect::KeyRule::of(&leaf, false);
            inspect::describe_under(&Loaded::without_key(leaf), at, rule)
        },
        result,
    }
}

/// [`EnvironmentInfo::name`] when the certificates show no TI environment.
pub const NO_ENVIRONMENT: &str = "none";

fn reference(request: &Request) -> Reference {
    if request.at.is_some() {
        Reference::Given
    } else {
        Reference::Now
    }
}

/// The OCSP settings `request` gives, with the rule they came to under the profile's;
/// none with the defaults.
fn ocsp_settings(request: &Request, profile_rule: Option<TimeRule>) -> Option<OcspSettings> {
    let given = request.ocsp_responder.is_some()
        || request.ocsp_max_age.is_some()
        || request.ocsp_time_rule.is_some();
    let rule = request.ocsp_time_rule.or(profile_rule).unwrap_or_default();
    given.then(|| OcspSettings {
        responder_url: request.ocsp_responder.clone(),
        time_rule: rule.as_str(),
        max_response_age_ms: u64::try_from(
            request
                .ocsp_max_age
                .unwrap_or(rule.default_max_age())
                .as_millis(),
        )
        .unwrap_or(u64::MAX),
    })
}

/// `cert`'s key in words; the time does not change the words, only the status beside them.
pub fn key_name(cert: &ti_pki::Certificate) -> String {
    ti_pki::key::classify_key(cert.public_key_info(), Timestamp(0)).1
}

fn chain(result: &ValidationResult) -> Vec<ChainEntry> {
    result
        .chain
        .iter()
        .zip(&result.positions)
        .enumerate()
        .map(|(i, (cert, position))| ChainEntry {
            position: position.as_str(),
            subject: cert.subject().to_string(),
            common_name: cert.subject_cn().to_owned(),
            not_after: cert.not_after().to_string(),
            key: key_name(cert),
            revocation: result
                .cert_results
                .get(i)
                .and_then(|r| r.revocation.as_ref())
                .map(revocation_entry),
            pem: cert.to_pem(),
        })
        .collect()
}

impl Verification {
    /// Whether the chain reaches a root.
    pub fn complete(&self) -> bool {
        self.result.positions.last() == Some(&ChainPosition::Root)
    }
}

/// The TLS profile `--validation-profile auto` judges a server reached with `--connect`
/// under, and why. `ti` when its end entity has a TI certificate type, or when its issuer is
/// a CA of the verified TSL of the environment (`env`, else detected from `certs`); `web`
/// otherwise, a chain whose environment cannot be detected included. A file is never a TLS
/// server: this is for `--connect` only.
///
/// The TSL is the one at hand, cached or none, never downloaded for the choice: a server
/// on the internet need not wait for, or fail on, the TI's download points. A TI server
/// this misses has a certificate without a TI type under a CA of a TSL not cached, and is
/// then refused under `web`, whose roots hold no TI root.
///
/// # Errors
///
/// The errors of [`Session::new`].
pub fn server_profile(
    client: &Client,
    dirs: &Dirs,
    env: Option<Env>,
    certs: &[Certificate],
    at: Option<Timestamp>,
    warn: impl Fn(Warning),
) -> Result<(TlsProfile, String), Error> {
    let Some(ee) = certs.first() else {
        return Ok((TlsProfile::Web, "auto: no certificate".into()));
    };
    if let Some(cert_type) = profile::select_for_cert(ee).cert_type {
        return Ok((
            TlsProfile::Ti,
            format!("auto: a TI certificate, {cert_type}"),
        ));
    }
    let not_ti = "auto: not a TI certificate";
    let env = match environment(env, certs, at.unwrap_or_else(Timestamp::now)) {
        Ok((env, _)) => env,
        Err(Error::EnvironmentUndetected(_)) => return Ok((TlsProfile::Web, not_ti.into())),
        Err(e) => return Err(e),
    };
    let session = Session::new(client, dirs, true, warn)?;
    let loaded = session.load_env(env, false, at).ok();
    // Offline with nothing cached, the store holds the embedded roots and no TSL.
    let Some((_, material)) = loaded.filter(|(_, m)| m.info.tsl.is_some()) else {
        return Ok((
            TlsProfile::Web,
            format!("{not_ti}, and no {env} TSL at hand to check its issuer"),
        ));
    };
    let issuer = material
        .store
        .intermediates()
        .iter()
        .find(|ca| ca.subject_der() == ee.issuer_der());
    Ok(match issuer {
        Some(ca) => (
            TlsProfile::Ti,
            format!("auto: issued by {}, a CA of the {env} TSL", ca.subject_cn()),
        ),
        None => (
            TlsProfile::Web,
            format!("{not_ti}, nor issued by a CA of the {env} TSL"),
        ),
    })
}

/// The environment to validate in; `None` asks the certificates. Non-production evidence
/// maps to ref: ref and test share their roots, so the choice only matters once the TSL
/// and OCSP come into play.
///
/// # Errors
///
/// [`Error::EnvironmentUndetected`] with each method tried and its outcome, one per line.
pub fn environment(
    choice: Option<Env>,
    certs: &[Certificate],
    at: Timestamp,
) -> Result<(Env, Option<Detection>), Error> {
    if let Some(env) = choice {
        return Ok((env, None));
    }
    let found = detect_trust_domain(certs, at);
    let (Some(tier), Some(method)) = (found.domain, found.method) else {
        let tried: Vec<String> = found
            .steps
            .iter()
            .map(|step| format!("{}: {}", step.method, step.outcome))
            .collect();
        return Err(Error::EnvironmentUndetected(tried.join("\n")));
    };
    let env = match tier {
        Tier::Prod => Env::Prod,
        Tier::NonProd => Env::Ref,
    };
    Ok((
        env,
        Some(Detection {
            method: method.as_str(),
            detail: found.detail,
        }),
    ))
}

fn validator(
    choice: ProfileChoice,
    config: &TrustConfig,
    store: Arc<TrustStore>,
    ee: &Certificate,
    warnings: &mut Vec<Finding>,
) -> (Validator, ProfileInfo) {
    let chain_only = |reason, detail: String| ProfileInfo {
        name: None,
        reason,
        detail,
    };
    let p = match choice {
        ProfileChoice::ChainOnly => {
            return (
                Validator::new(config, store),
                chain_only("disabled", "chain only, as requested".into()),
            );
        }
        ProfileChoice::Auto => {
            let selection = profile::select_for_cert(ee);
            let (Some(p), Some(t)) = (selection.profile, selection.cert_type) else {
                let code = if selection.reason == SelectReason::Ambiguous {
                    "profile_ambiguous"
                } else {
                    "profile_not_detected"
                };
                warnings.push(Finding {
                    code: code.into(),
                    subject: ee.subject_cn().to_owned(),
                    message: format!("{}; checked the chain only", selection.detail),
                });
                return (
                    Validator::new(config, store),
                    chain_only(selection.reason.as_str(), selection.detail),
                );
            };
            return (
                p.validator(config, store, t),
                ProfileInfo {
                    name: Some(p.name),
                    reason: selection.reason.as_str(),
                    detail: selection.detail,
                },
            );
        }
        ProfileChoice::Forced(p) => p,
    };
    let forced = |detail: String| ProfileInfo {
        name: Some(p.name),
        reason: "forced",
        detail,
    };
    let Some(t) = detect_certificate_type(ee) else {
        let validator = Validator {
            required_role_oids: p.required_role_oids.to_vec(),
            accepted_types: p.accepts_types.to_vec(),
            revocation: p.revocation_mode(config),
            ..Validator::new(config, store)
        };
        return (
            validator,
            forced("type not detected; checked the profile's roles only".into()),
        );
    };
    (p.validator(config, store, t), forced(String::new()))
}

fn revocation_entry(r: &RevocationResult) -> RevocationEntry {
    RevocationEntry {
        status: r.status.as_str(),
        reason: r.reason.clone(),
        responder_url: r.responder_url.clone(),
        responder: r.responder_name.clone(),
        authorization: r.authorization.as_ref().map(|a| match a {
            ResponderAuthorization::Issuer => "issuer",
            ResponderAuthorization::Delegate => "delegate",
            ResponderAuthorization::TslListed { .. } => "tsl_listed",
            _ => "other",
        }),
        produced_at: r.produced_at.map(|t| t.to_string()),
        revoked_at: r.revoked_at.map(|t| t.to_string()),
        cached: r.from_cache,
    }
}

/// The name of `mode` as [`Verification::revocation_mode`] gives it.
pub fn mode_name(mode: RevocationMode) -> &'static str {
    match mode {
        RevocationMode::HardFail => "hard-fail",
        RevocationMode::SoftFail => "soft-fail",
        RevocationMode::Disabled => "disabled",
    }
}
