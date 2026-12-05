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

//! The server's PKI, made in the test: a root, a component CA and the C.FD.AUT certificate
//! the server signs its keys with, and the CA's OCSP responses about it. Every key exists
//! only while the test runs.

use std::str::FromStr as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use const_oid::ObjectIdentifier;
use der::Encode as _;
use der::asn1::{GeneralizedTime, OctetString};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, Signature, SigningKey};
use sha2::{Digest as _, Sha256};
use x509_cert::TbsCertificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder as _, CertificateBuilder};
use x509_cert::ext::pkix::{
    BasicConstraints, CertificatePolicies, KeyUsage, KeyUsages, certpolicy::PolicyInformation,
};
use x509_cert::ext::{Extension, ToExtension as _};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};

const POLICY_GEM_OR_CP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.276.0.76.4.163");
const CERT_TYPE_FD_AUT: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.276.0.76.4.155");
const CERT_TYPE_FD_SIG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.276.0.76.4.203");
const ADMISSION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.8.3.3");
const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OCSP_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
const CERT_HASH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.8.3.13");

/// gemSpec_OID GS-A_4446-21: oid_zeta-guard.
pub const ROLE_ZETA_GUARD: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.276.0.76.4.328");
/// gemSpec_OID: oid_epa_vau, a role the ZETA client does not want.
pub const ROLE_EPA_VAU: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.276.0.76.4.209");

pub fn new_key() -> SigningKey {
    loop {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).unwrap();
        if let Ok(key) = SigningKey::from_slice(&bytes) {
            return key;
        }
    }
}

fn serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).unwrap();
    bytes[0] &= 0x7f;
    SerialNumber::new(&bytes).unwrap()
}

/// Now, in seconds since the epoch.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Valid from an hour ago for a month.
pub fn valid() -> Validity {
    let now = SystemTime::now();
    Validity::new(
        Time::try_from(now - Duration::from_hours(1)).unwrap(),
        Time::try_from(now + Duration::from_hours(30 * 24)).unwrap(),
    )
}

/// Valid two days ago, expired yesterday.
pub fn expired() -> Validity {
    let now = SystemTime::now();
    Validity::new(
        Time::try_from(now - Duration::from_hours(48)).unwrap(),
        Time::try_from(now - Duration::from_hours(24)).unwrap(),
    )
}

/// What the end-entity certificate is made as.
#[derive(Clone)]
pub struct Leaf {
    pub validity: Validity,
    /// The certificate type in its policies.
    pub cert_type: ObjectIdentifier,
    /// The role of its admission, if any.
    pub role: Option<ObjectIdentifier>,
}

impl Default for Leaf {
    fn default() -> Leaf {
        Leaf {
            validity: valid(),
            cert_type: CERT_TYPE_FD_AUT,
            role: Some(ROLE_ZETA_GUARD),
        }
    }
}

impl Leaf {
    pub fn fd_sig() -> ObjectIdentifier {
        CERT_TYPE_FD_SIG
    }
}

struct Profile {
    issuer: Name,
    subject: Name,
    leaf: Option<Leaf>,
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len().to_be_bytes();
    let [.., hi, lo] = len;
    match content.len() {
        0..0x80 => out.push(lo),
        0x80..0x100 => out.extend_from_slice(&[0x81, lo]),
        _ => out.extend_from_slice(&[0x82, hi, lo]),
    }
    out.extend_from_slice(content);
    out
}

fn oid(oid: &ObjectIdentifier) -> Vec<u8> {
    tlv(0x06, oid.as_bytes())
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// The admission extension (Common PKI) with one profession info for `role`:
/// AdmissionSyntax { contentsOfAdmissions { Admissions { professionInfos { ProfessionInfo {
/// professionItems { "ZETA Guard" }, professionOIDs { role } } } } } }.
fn admission(role: &ObjectIdentifier) -> Vec<u8> {
    let items = seq(&[&tlv(0x0c, b"ZETA Guard")]);
    let oids = seq(&[&oid(role)]);
    let info = seq(&[&items, &oids]);
    let admissions = seq(&[&seq(&[&info])]);
    seq(&[&seq(&[&admissions])])
}

impl BuilderProfile for Profile {
    fn get_issuer(&self, _: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _: SubjectPublicKeyInfoRef<'_>,
        _: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let subject = tbs.subject();
        let Some(leaf) = &self.leaf else {
            return Ok(vec![
                BasicConstraints {
                    ca: true,
                    path_len_constraint: None,
                }
                .to_extension(subject, &[])?,
                KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign).to_extension(subject, &[])?,
            ]);
        };
        let policy = |oid| PolicyInformation {
            policy_identifier: oid,
            policy_qualifiers: None,
        };
        let mut extensions = vec![
            KeyUsage(KeyUsages::DigitalSignature.into()).to_extension(subject, &[])?,
            CertificatePolicies(vec![policy(POLICY_GEM_OR_CP), policy(leaf.cert_type)])
                .to_extension(subject, &[])?,
        ];
        if let Some(role) = &leaf.role {
            extensions.push(Extension {
                extn_id: ADMISSION,
                critical: false,
                extn_value: OctetString::new(admission(role)).unwrap(),
            });
        }
        Ok(extensions)
    }
}

/// A key and the name it is certified under.
pub struct Party {
    pub key: SigningKey,
    pub name: Name,
    pub der: Vec<u8>,
}

impl Party {
    fn certify(cn: &str, issuer: Option<&Party>, leaf: Option<Leaf>) -> Party {
        let key = new_key();
        let name = Name::from_str(&format!("CN={cn} TEST-ONLY")).unwrap();
        let (issuer_name, issuer_key) = match issuer {
            Some(issuer) => (issuer.name.clone(), &issuer.key),
            None => (name.clone(), &key),
        };
        let validity = leaf.as_ref().map_or_else(valid, |l| l.validity);
        let profile = Profile {
            issuer: issuer_name,
            subject: name.clone(),
            leaf,
        };
        let spki = SubjectPublicKeyInfoOwned::from_key(key.verifying_key()).unwrap();
        let der = CertificateBuilder::new(profile, serial(), validity, spki)
            .unwrap()
            .build::<_, DerSignature>(issuer_key)
            .unwrap()
            .to_der()
            .unwrap();
        Party { key, name, der }
    }
}

/// The OCSP status a response states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Good,
    Revoked,
    Unknown,
}

/// A root, the CA under it and the server's certificate.
pub struct Pki {
    pub root: Party,
    pub ca: Party,
    pub leaf: Party,
}

impl Pki {
    pub fn new(leaf: Leaf) -> Pki {
        let root = Party::certify("GEM.RCA", None, None);
        let ca = Party::certify("GEM.KOMP-CA", Some(&root), None);
        let leaf = Party::certify("zeta-guard.example", Some(&ca), Some(leaf));
        Pki { root, ca, leaf }
    }

    /// The CA's OCSP response about the leaf: `status`, produced `age` ago, with the
    /// certHash extension, signed by the CA (RFC 6960 §4.2.1).
    pub fn ocsp(&self, status: Status, age: Duration) -> Vec<u8> {
        let leaf = ti_pki::Certificate::from_der(&self.leaf.der).unwrap();
        let ca = ti_pki::Certificate::from_der(&self.ca.der).unwrap();
        let produced = SystemTime::now() - age;
        let time = |t: SystemTime| {
            GeneralizedTime::from_system_time(t)
                .unwrap()
                .to_der()
                .unwrap()
        };
        let sha256 = seq(&[&oid(&SHA256)]);
        let cert_id = seq(&[
            &sha256,
            &tlv(0x04, &Sha256::digest(ca.subject_der())),
            &tlv(0x04, &Sha256::digest(ca.public_key())),
            &tlv(0x02, leaf.serial()),
        ]);
        let status = match status {
            Status::Good => vec![0x80, 0x00],
            Status::Revoked => tlv(0xa1, &time(produced - Duration::from_hours(1))),
            Status::Unknown => vec![0x82, 0x00],
        };
        let cert_hash = seq(&[&sha256, &tlv(0x04, &Sha256::digest(&self.leaf.der))]);
        let extension = seq(&[&oid(&CERT_HASH), &tlv(0x04, &cert_hash)]);
        let single = seq(&[
            &cert_id,
            &status,
            &time(produced),
            &tlv(0xa0, &time(produced + Duration::from_hours(48))),
            &tlv(0xa1, &seq(&[&extension])),
        ]);
        let tbs = seq(&[
            &tlv(0xa1, &self.ca.name.to_der().unwrap()),
            &time(produced),
            &seq(&[&single]),
        ]);
        let signature: Signature = self.ca.key.sign(&tbs);
        let signature = signature.to_der();
        let mut bits = vec![0u8];
        bits.extend_from_slice(signature.as_bytes());
        let basic = seq(&[&tbs, &seq(&[&oid(&ECDSA_WITH_SHA256)]), &tlv(0x03, &bits)]);
        let bytes = seq(&[&oid(&OCSP_BASIC), &tlv(0x04, &basic)]);
        seq(&[&[0x0a, 0x01, 0x00], &tlv(0xa0, &bytes)])
    }
}
