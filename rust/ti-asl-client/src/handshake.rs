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

//! The handshake (gemSpec_Krypt 7.1) as a unit without I/O (doc-9 R4): each step takes the
//! server's bytes, and the clock where a check needs it, and returns the next state and the
//! bytes to send. The host posts them and reads the answers; it decides nothing.
//!
//! ```text
//! start ── M1 ──▶ POST /ASL            ── 200, ZETA-ASL-CID, M2 ──▶ AwaitingM2::receive_m2
//!       ── GET /CertData.<hash>-<cdv> (or the host's cache, A_26923) ──▶ AwaitingKeys::finish_keys
//!       ── M3 ──▶ POST <CID>           ── 200, M4 ──▶ AwaitingM4::receive_m4 ──▶ Session
//! ```
//!
//! Each state is consumed by its step, so a step runs once, and the secrets it holds are
//! wiped when it is dropped, whether the step succeeded or failed (doc-9 R7). No state is
//! `Clone`, and none has a `Debug` that shows a key.

use core::fmt;

use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use ti_types::{Tier, Timestamp};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{self, EncapsulationKey, Ephemeral, Key};
use crate::error::{Error, KeyOf, Message};
use crate::messages::{
    CertData, Message1, Message2, Message3, Message3Inner, Message4, PublicKeys, SignedPublicKeys,
};
use crate::session::Session;
use crate::verify::{self, Check, KeyReport, Verification};

/// A_26932: the path message 1 is posted to.
pub const PATH: &str = "/ASL";
/// A_26935: the response header that carries the channel's path.
pub const CID_HEADER: &str = "ZETA-ASL-CID";
/// The media type of the handshake's messages, the CertData and the errors.
pub const CONTENT_TYPE_CBOR: &str = "application/cbor";

/// A_26936: the longest channel path a client takes.
const MAX_CID_LEN: usize = 200;

/// What the client is configured with.
#[derive(Clone, Debug)]
pub struct Config {
    /// Production or not: the PU/nonPU byte of every record (A_26927), and whether the
    /// tracing header may be sent (A_26942).
    pub tier: Tier,
    /// How the server's signed keys are checked (A_26938).
    pub verification: Verification,
}

/// A_26932: a fresh handshake: the client's ephemeral keys and message 1.
///
/// # Errors
///
/// [`Error::Config`] for production without [`Verification::Enforce`] or with trust
/// material ti-pki refuses for the tier; [`Error::Random`] when the operating system gives
/// no randomness.
pub fn start(config: Config) -> Result<(AwaitingM2, Vec<u8>), Error> {
    // A production client that does not authenticate its server would be one by
    // configuration alone; off and warn are for test environments (TASK-342).
    if config.tier == Tier::Prod && !matches!(config.verification, Verification::Enforce(_)) {
        return Err(Error::Config("production requires enforce"));
    }
    if let Some(trust) = config.verification.trust() {
        trust.check_tier(config.tier)?;
    }
    let ephemeral = Ephemeral::generate()?;
    let (ecdh_pk, mlkem_pk) = ephemeral.public()?;
    let m1 = Message1 { ecdh_pk, mlkem_pk }.encode();
    Ok((
        AwaitingM2 {
            config,
            ephemeral,
            m1: m1.clone(),
        },
        m1,
    ))
}

/// After message 1: waiting for the server's message 2.
pub struct AwaitingM2 {
    config: Config,
    ephemeral: Ephemeral,
    m1: Vec<u8>,
}

impl fmt::Debug for AwaitingM2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwaitingM2").finish_non_exhaustive()
    }
}

/// A_26936: the channel's path, at most 200 characters of `A-Za-z0-9-/`, starting with `/`.
fn check_cid(cid: Option<&str>) -> Result<String, Error> {
    let cid = cid.ok_or(Error::Cid)?;
    let allowed = |b: &u8| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'/';
    if cid.is_empty()
        || cid.len() > MAX_CID_LEN
        || !cid.starts_with('/')
        || !cid.as_bytes().iter().all(allowed)
    {
        return Err(Error::Cid);
    }
    Ok(cid.to_owned())
}

impl AwaitingM2 {
    /// A_26936, A_26937: takes message 2 and the `ZETA-ASL-CID` header of its answer: the
    /// shared secret `ss_e`, K1, the signed public keys opened and decoded, and their keys
    /// checked (A_26938: a P-256 point, a valid ML-KEM-768 key).
    ///
    /// # Errors
    ///
    /// [`Error::Cid`], [`Error::Decode`] of message 2, the signed keys or the public keys,
    /// [`Error::EcdhKey`], [`Error::MlKemKey`], [`Error::Aead`].
    pub fn receive_m2(self, cid: Option<&str>, m2: &[u8]) -> Result<AwaitingKeys, Error> {
        let cid = check_cid(cid)?;
        let message = Message2::decode(m2)?;
        let ss_e = self
            .ephemeral
            .decapsulate(&message.ecdh_ct, &message.mlkem_ct)?;
        let k1 = crypto::hkdf::<64>(ss_e.as_slice())?;
        let k1_c2s = crypto::key_at(k1.as_slice(), 0)?;
        let k1_s2c = crypto::key_at(k1.as_slice(), 32)?;
        let signed = crypto::open(&k1_s2c, &message.aead_ct, Message::M2)?;
        let signed = SignedPublicKeys::decode(&signed)?;
        let keys = PublicKeys::decode(&signed.signed_pub_keys)?;
        let ecdh_pk = crypto::ecdh_key(&keys.ecdh_pk, KeyOf::ServerStatic)?;
        let mlkem_pk = crypto::mlkem_key(&keys.mlkem_pk, KeyOf::ServerStatic)?;
        Ok(AwaitingKeys {
            config: self.config,
            cid,
            m1: self.m1,
            m2: m2.to_vec(),
            ss_e,
            k1_c2s,
            signed,
            keys,
            ecdh_pk,
            mlkem_pk,
        })
    }
}

/// After message 2: the server's signed keys, to be checked against its certificate
/// before message 3 (A_26938).
#[derive(ZeroizeOnDrop)]
pub struct AwaitingKeys {
    #[zeroize(skip)]
    config: Config,
    #[zeroize(skip)]
    cid: String,
    #[zeroize(skip)]
    m1: Vec<u8>,
    #[zeroize(skip)]
    m2: Vec<u8>,
    ss_e: Zeroizing<[u8; 64]>,
    k1_c2s: Key,
    #[zeroize(skip)]
    signed: SignedPublicKeys,
    #[zeroize(skip)]
    keys: PublicKeys,
    #[zeroize(skip)]
    ecdh_pk: p256::PublicKey,
    #[zeroize(skip)]
    mlkem_pk: EncapsulationKey,
}

impl fmt::Debug for AwaitingKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwaitingKeys")
            .field("cid", &self.cid)
            .finish_non_exhaustive()
    }
}

impl AwaitingKeys {
    /// The channel's path from `ZETA-ASL-CID`.
    pub fn cid(&self) -> &str {
        &self.cid
    }

    /// The signed public keys as received.
    pub fn signed_keys(&self) -> &SignedPublicKeys {
        &self.signed
    }

    /// The server's public keys inside them.
    pub fn public_keys(&self) -> &PublicKeys {
        &self.keys
    }

    /// A_26922: the path of the CertData the signed keys name,
    /// `/CertData.<hex cert_hash>-<cdv>`; `None` when the configuration checks no
    /// certificate, or the `cdv` is no natural number. The host may answer it from its cache
    /// (A_26923): the CertData proves itself by `cert_hash`, wherever it came from.
    pub fn cert_data_path(&self) -> Option<String> {
        if !self.config.verification.needs_cert_data() || self.signed.cdv == 0 {
            return None;
        }
        let mut path = String::from("/CertData.");
        for b in self.signed.cert_hash {
            path.push(char::from(HEX[usize::from(b >> 4)]));
            path.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        path.push('-');
        path.push_str(&self.signed.cdv.to_string());
        Some(path)
    }

    /// A_26938, A_26937: checks the signed keys with the CertData the host fetched (`None`
    /// if it has none) at `now`, then encapsulates to the server's keys, derives K2 and
    /// writes message 3. Under [`Verification::Enforce`] the first check that does not hold
    /// ends the handshake here, before message 3.
    ///
    /// # Errors
    ///
    /// [`Error::ServerKeys`] under enforce; [`Error::Decode`] of a CertData under enforce;
    /// [`Error::Random`].
    pub fn finish_keys(
        self,
        cert_data: Option<&[u8]>,
        now: Timestamp,
    ) -> Result<(AwaitingM4, Vec<u8>), Error> {
        let enforce = matches!(self.config.verification, Verification::Enforce(_));
        let cert_data = match cert_data.map(CertData::decode).transpose() {
            Ok(cert_data) => Ok(cert_data),
            Err(e) if enforce => return Err(e),
            Err(_) => Err(()),
        };
        let fetched = match &cert_data {
            Ok(Some(cert_data)) => verify::Fetched::Decoded(cert_data),
            Ok(None) => verify::Fetched::Missing,
            Err(()) => verify::Fetched::Undecodable,
        };
        let mut report = verify::new_report();
        verify::check_expiry(&mut report, &self.keys, now);
        verify::record_held(&mut report, Check::EcdhKey);
        verify::record_held(&mut report, Check::MlKemKey);
        if self.config.verification.needs_cert_data() {
            verify::check_certificate(
                &mut report,
                &self.signed,
                fetched,
                self.config.verification.trust(),
                now,
            );
        }
        if enforce && let Some(check) = report.first_not_held() {
            return Err(Error::ServerKeys(check));
        }

        let sent = crypto::encapsulate(&self.ecdh_pk, &self.mlkem_pk)?;
        let mut ikm = Zeroizing::new([0u8; 128]);
        ikm[..64].copy_from_slice(self.ss_e.as_slice());
        ikm[64..].copy_from_slice(sent.ss.as_slice());
        let k2 = crypto::hkdf::<160>(ikm.as_slice())?;
        let inner = Message3Inner {
            ecdh_ct: sent.ecdh_ct.clone(),
            mlkem_ct: sent.mlkem_ct.clone(),
            erp: false,
            eso: false,
        }
        .encode();
        let aead_ct = crypto::seal(&self.k1_c2s, &inner)?;
        let client_hash = Sha256::new()
            .chain_update(&self.m1)
            .chain_update(&self.m2)
            .chain_update(&aead_ct)
            .finalize();
        let kc_c2s = crypto::key_at(k2.as_slice(), 0)?;
        let key_confirmation = crypto::seal(&kc_c2s, &client_hash)?;
        let m3 = Message3 {
            aead_ct,
            key_confirmation,
        }
        .encode();
        // A_26941: the server confirms M1 ‖ M2 ‖ M3, each as sent and received.
        let server_hash: [u8; 32] = Sha256::new()
            .chain_update(&self.m1)
            .chain_update(&self.m2)
            .chain_update(&m3)
            .finalize()
            .into();
        let mut key_id = [0u8; 32];
        key_id.copy_from_slice(k2.get(128..160).ok_or(Error::Primitive)?);
        Ok((
            AwaitingM4 {
                tier: self.config.tier,
                cid: self.cid.clone(),
                expected: server_hash,
                kc_s2c: crypto::key_at(k2.as_slice(), 64)?,
                app_c2s: crypto::key_at(k2.as_slice(), 32)?,
                app_s2c: crypto::key_at(k2.as_slice(), 96)?,
                key_id,
                report,
            },
            m3,
        ))
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// After message 3: waiting for the server's key confirmation.
#[derive(ZeroizeOnDrop)]
pub struct AwaitingM4 {
    #[zeroize(skip)]
    tier: Tier,
    #[zeroize(skip)]
    cid: String,
    #[zeroize(skip)]
    expected: [u8; 32],
    kc_s2c: Key,
    app_c2s: Key,
    app_s2c: Key,
    #[zeroize(skip)]
    key_id: [u8; 32],
    #[zeroize(skip)]
    report: KeyReport,
}

impl fmt::Debug for AwaitingM4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwaitingM4")
            .field("cid", &self.cid)
            .finish_non_exhaustive()
    }
}

impl AwaitingM4 {
    /// A_26936: the channel's path, where message 3 is posted.
    pub fn cid(&self) -> &str {
        &self.cid
    }

    /// The report of the checks of A_26938, for the host to log under warn.
    pub fn key_report(&self) -> &KeyReport {
        &self.report
    }

    /// A_26941: opens message 4's key confirmation and compares it with the transcript of
    /// messages 1 to 3; the session's keys are released only then.
    ///
    /// # Errors
    ///
    /// [`Error::Decode`] of message 4, [`Error::Aead`], [`Error::Transcript`].
    pub fn receive_m4(mut self, m4: &[u8]) -> Result<Session, Error> {
        let message = Message4::decode(m4)?;
        let confirmed = crypto::open(&self.kc_s2c, &message.key_confirmation, Message::M4)?;
        if !bool::from(confirmed.as_slice().ct_eq(&self.expected)) {
            return Err(Error::Transcript);
        }
        let app_c2s = Zeroizing::new(*self.app_c2s);
        let app_s2c = Zeroizing::new(*self.app_s2c);
        self.app_c2s.zeroize();
        self.app_s2c.zeroize();
        Ok(Session::new(
            self.tier,
            core::mem::take(&mut self.cid),
            self.key_id,
            app_c2s,
            app_s2c,
            core::mem::replace(&mut self.report, verify::new_report()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// doc-9 R7: each state that holds a secret, and the type of each secret it holds or
    /// derives, wipes itself when dropped. That each step consumes its state, so that a
    /// failing step drops it as a succeeding one does, the signatures of the steps show.
    #[test]
    fn handshake_state_and_secret_types_wipe_on_drop() {
        fn wipes<T: ZeroizeOnDrop>() {}
        wipes::<AwaitingKeys>();
        wipes::<AwaitingM4>();
        wipes::<Session>();
        wipes::<p256::SecretKey>();
        wipes::<ml_kem::DecapsulationKey<ml_kem::MlKem768>>();
        wipes::<Key>();
        wipes::<Zeroizing<[u8; 64]>>();
        wipes::<Zeroizing<[u8; 160]>>();
    }

    /// A_26936: the CID is a path of at most 200 characters of A-Za-z0-9-/ that starts
    /// with a slash; anything else, or none, ends the handshake.
    #[test]
    fn a_26936_the_cid_is_a_short_path_of_the_allowed_characters() {
        assert!(check_cid(Some("/ASL/1b4f0e98")).is_ok());
        assert!(check_cid(Some(&format!("/{}", "a".repeat(199)))).is_ok());
        for bad in [
            None,
            Some(""),
            Some("ASL/1"),
            Some("/ASL/1?x=1"),
            Some("/ASL/../x y"),
            Some("/ASL/%2e"),
            Some("/ASL/\u{e9}"),
        ] {
            assert_eq!(check_cid(bad), Err(Error::Cid), "{bad:?}");
        }
        assert_eq!(
            check_cid(Some(&format!("/{}", "a".repeat(200)))),
            Err(Error::Cid)
        );
    }
}
