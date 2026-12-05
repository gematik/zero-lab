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

//! The primitives of the handshake: P-256 ECDH and ML-KEM-768 as KEMs, the HKDF, AES-GCM.
//!
//! Every secret lives in a buffer that is wiped when it is dropped, on success and on every
//! error path alike (doc-9 R7), and no type here has a `Debug` that would show one.
//! Randomness is drawn from the operating system at each use (doc-9 R3): there is no
//! generator state that a fork could copy (backlog doc-8, finding 3).

use aes_gcm::AesGcm;
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce, Tag};
use aes_gcm::aes::Aes256;
use hkdf::Hkdf;
use ml_kem::{Decapsulate, KeyExport, MlKem768, TryKeyInit};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, KeyOf, Message};
use crate::messages::{EcdhPoint, MLKEM768_CT_LEN, MLKEM768_KEY_LEN};

type Aes256Gcm = AesGcm<Aes256, U12>;
type DecapsulationKey = ml_kem::DecapsulationKey<MlKem768>;
pub(crate) type EncapsulationKey = ml_kem::EncapsulationKey<MlKem768>;

/// A_26934: the IV of a handshake ciphertext, 96 bits.
pub(crate) const IV_LEN: usize = 12;
/// A_26934: the authentication tag, 128 bits.
pub(crate) const TAG_LEN: usize = 16;

/// A 256-bit key, wiped on drop.
pub(crate) type Key = Zeroizing<[u8; 32]>;

/// `N` bytes from the operating system's random source.
pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| Error::Random)?;
    Ok(bytes)
}

/// A fresh P-256 key. A 32-byte string is a valid scalar with probability 1 - 2^-32; the
/// rare one that is zero or not below the order is drawn again.
fn p256_key() -> Result<p256::SecretKey, Error> {
    for _ in 0..8 {
        let bytes = random::<32>()?;
        if let Ok(key) = p256::SecretKey::from_slice(bytes.as_slice()) {
            return Ok(key);
        }
    }
    Err(Error::Random)
}

/// `key` as the messages carry it.
fn point_of(key: &p256::PublicKey) -> Result<EcdhPoint, Error> {
    let sec1 = key.to_sec1_bytes();
    // SEC 1 §2.3.3: P-256 points are written uncompressed, 0x04 ‖ x ‖ y.
    let (Some(x), Some(y)) = (sec1.get(1..33), sec1.get(33..65)) else {
        return Err(Error::Primitive);
    };
    let (Ok(x), Ok(y)) = (x.try_into(), y.try_into()) else {
        return Err(Error::Primitive);
    };
    Ok(EcdhPoint { x, y })
}

/// A_26938, doc-9 R2: the point as a P-256 public key, refused when it is not on the curve
/// or is the identity (NIST SP 800-56A §5.6.2.3).
pub(crate) fn ecdh_key(point: &EcdhPoint, of: KeyOf) -> Result<p256::PublicKey, Error> {
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&point.x);
    sec1[33..].copy_from_slice(&point.y);
    p256::PublicKey::from_sec1_bytes(&sec1).map_err(|_| Error::EcdhKey(of))
}

/// A_26938, doc-9 R2: the key as an ML-KEM-768 encapsulation key, refused when it fails the
/// encapsulation key check of FIPS 203 §7.2, which libasl leaves out (doc-8, finding 4).
pub(crate) fn mlkem_key(
    key: &[u8; MLKEM768_KEY_LEN],
    of: KeyOf,
) -> Result<EncapsulationKey, Error> {
    EncapsulationKey::new_from_slice(key).map_err(|_| Error::MlKemKey(of))
}

fn ecdh(secret: &p256::SecretKey, peer: &p256::PublicKey) -> Zeroizing<[u8; 32]> {
    let scalar = Zeroizing::new(secret.to_nonzero_scalar());
    let shared = p256::ecdh::diffie_hellman(&*scalar, peer.as_affine());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(shared.raw_secret_bytes());
    out
}

/// The client's ephemeral keys of message 1 (A_26932). They are consumed by
/// [`Ephemeral::decapsulate`], so each is used for one handshake only; the ML-KEM key wipes
/// itself on drop, the P-256 key too.
pub(crate) struct Ephemeral {
    ecdh: p256::SecretKey,
    mlkem: DecapsulationKey,
}

impl Ephemeral {
    pub(crate) fn generate() -> Result<Ephemeral, Error> {
        let ecdh = p256_key()?;
        // FIPS 203 §7.1: the key pair from the 64-byte seed d ‖ z, drawn into the array
        // from_seed takes, so that no unwiped copy is left behind here.
        let mut seed = Zeroizing::new(ml_kem::Seed::default());
        getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Random)?;
        let mlkem = DecapsulationKey::from_seed(*seed);
        Ok(Ephemeral { ecdh, mlkem })
    }

    /// The public keys for message 1.
    pub(crate) fn public(&self) -> Result<(EcdhPoint, Box<[u8; MLKEM768_KEY_LEN]>), Error> {
        let point = point_of(&self.ecdh.public_key())?;
        let key: [u8; MLKEM768_KEY_LEN] = self.mlkem.encapsulation_key().to_bytes().into();
        Ok((point, Box::new(key)))
    }

    /// A_26937: `ss_e = ss_e_ecdh ‖ ss_e_mlkem768` from message 2's `ECDH_ct` and
    /// `ML-KEM-768_ct`.
    pub(crate) fn decapsulate(
        self,
        ecdh_ct: &EcdhPoint,
        mlkem_ct: &[u8; MLKEM768_CT_LEN],
    ) -> Result<Zeroizing<[u8; 64]>, Error> {
        let peer = ecdh_key(ecdh_ct, KeyOf::ServerEphemeral)?;
        let mut ss = Zeroizing::new([0u8; 64]);
        ss[..32].copy_from_slice(ecdh(&self.ecdh, &peer).as_slice());
        // FIPS 203 §6.3: decapsulation of a well-sized ciphertext never fails; a wrong one
        // yields the implicit-rejection secret, and message 2's AEAD_ct does not open.
        let kem = self
            .mlkem
            .decapsulate_slice(mlkem_ct)
            .map_err(|_| Error::Primitive)?;
        ss[32..].copy_from_slice(kem.as_slice());
        let mut kem = kem;
        zeroize::Zeroize::zeroize(kem.as_mut_slice());
        Ok(ss)
    }
}

/// A_26937: the encapsulation to the server's semi-static keys, `ss_s` and the two
/// ciphertexts of message 3's inner layer.
pub(crate) struct Encapsulated {
    pub(crate) ecdh_ct: EcdhPoint,
    pub(crate) mlkem_ct: Box<[u8; MLKEM768_CT_LEN]>,
    pub(crate) ss: Zeroizing<[u8; 64]>,
}

pub(crate) fn encapsulate(
    ecdh_pk: &p256::PublicKey,
    mlkem_pk: &EncapsulationKey,
) -> Result<Encapsulated, Error> {
    let ephemeral = p256_key()?;
    let mut ss = Zeroizing::new([0u8; 64]);
    ss[..32].copy_from_slice(ecdh(&ephemeral, ecdh_pk).as_slice());
    let ecdh_ct = point_of(&ephemeral.public_key())?;
    // FIPS 203 §6.2: the 32 random bytes m of ML-KEM.Encaps, drawn here so that a failing
    // random source is an error rather than a panic inside a generator.
    let mut m = Zeroizing::new(ml_kem::B32::default());
    getrandom::fill(m.as_mut_slice()).map_err(|_| Error::Random)?;
    let (ct, kem) = mlkem_pk.encapsulate_deterministic(&m);
    ss[32..].copy_from_slice(kem.as_slice());
    let mut kem = kem;
    zeroize::Zeroize::zeroize(kem.as_mut_slice());
    let mlkem_ct: [u8; MLKEM768_CT_LEN] = ct.into();
    Ok(Encapsulated {
        ecdh_ct,
        mlkem_ct: Box::new(mlkem_ct),
        ss,
    })
}

/// A_26935, A_26937: HKDF-SHA-256 (RFC 5869) without salt and with empty info, `N` bytes.
pub(crate) fn hkdf<const N: usize>(ikm: &[u8]) -> Result<Zeroizing<[u8; N]>, Error> {
    let mut out = Zeroizing::new([0u8; N]);
    Hkdf::<Sha256>::new(None, ikm)
        .expand(&[], out.as_mut_slice())
        .map_err(|_| Error::Primitive)?;
    Ok(out)
}

/// 32 bytes of `okm` from `at` on, as a key.
pub(crate) fn key_at(okm: &[u8], at: usize) -> Result<Key, Error> {
    let mut key = Zeroizing::new([0u8; 32]);
    let part = okm.get(at..at + 32).ok_or(Error::Primitive)?;
    key.copy_from_slice(part);
    Ok(key)
}

/// AES-256-GCM over `plaintext` with `aad`, under `iv`: ciphertext ‖ tag appended to `out`.
pub(crate) fn seal_into(
    key: &[u8; 32],
    iv: &[u8; IV_LEN],
    aad: &[u8],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::Primitive)?;
    let nonce = Nonce::<Aes256Gcm>::from(*iv);
    let start = out.len();
    out.extend_from_slice(plaintext);
    let body = out.get_mut(start..).ok_or(Error::Primitive)?;
    let tag = cipher
        .encrypt_inout_detached(&nonce, aad, body.into())
        .map_err(|_| Error::Primitive)?;
    out.extend_from_slice(&tag);
    Ok(())
}

/// AES-256-GCM: opens `ciphertext ‖ tag` with `aad` under `iv`, or `what` did not open.
pub(crate) fn open_parts(
    key: &[u8; 32],
    iv: &[u8],
    aad: &[u8],
    sealed: &[u8],
    what: Message,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let fail = || Error::Aead(what);
    let body_len = sealed.len().checked_sub(TAG_LEN).ok_or_else(fail)?;
    let (body, tag) = sealed.split_at_checked(body_len).ok_or_else(fail)?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| fail())?;
    let nonce = Nonce::<Aes256Gcm>::try_from(iv).map_err(|_| fail())?;
    let tag = Tag::<Aes256Gcm>::try_from(tag).map_err(|_| fail())?;
    let mut buffer = Zeroizing::new(body.to_vec());
    cipher
        .decrypt_inout_detached(&nonce, aad, buffer.as_mut_slice().into(), &tag)
        .map_err(|_| fail())?;
    Ok(buffer)
}

/// A_26934: a handshake ciphertext, `IV ‖ ciphertext ‖ tag` with a random IV and no
/// associated data.
pub(crate) fn seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let iv = random::<IV_LEN>()?;
    let mut out = Vec::with_capacity(IV_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(iv.as_slice());
    seal_into(key, &iv, &[], plaintext, &mut out)?;
    Ok(out)
}

/// A_26934, doc-9 R1: opens a handshake ciphertext. One shorter than an IV and a tag does
/// not open, whatever its length (doc-8, findings 1 and 2: libasl panics there).
pub(crate) fn open(
    key: &[u8; 32],
    data: &[u8],
    what: Message,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (iv, sealed) = data.split_at_checked(IV_LEN).ok_or(Error::Aead(what))?;
    open_parts(key, iv, &[], sealed, what)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A_26934: IV ‖ ciphertext ‖ tag, a fresh IV each time, and what is sealed opens.
    #[test]
    fn a_26934_handshake_ciphertexts_carry_a_fresh_iv_and_a_full_tag() {
        let key = [7u8; 32];
        let a = seal(&key, b"hello").unwrap();
        let b = seal(&key, b"hello").unwrap();
        assert_eq!(a.len(), IV_LEN + 5 + TAG_LEN);
        assert_ne!(a[..IV_LEN], b[..IV_LEN]);
        assert_eq!(open(&key, &a, Message::M2).unwrap().as_slice(), b"hello");
        let mut tampered = a.clone();
        tampered[IV_LEN] ^= 1;
        assert_eq!(
            open(&key, &tampered, Message::M2),
            Err(Error::Aead(Message::M2))
        );
    }

    /// doc-8 findings 1 and 2: no length of a ciphertext panics; each shorter than IV and
    /// tag is refused as one that does not open.
    #[test]
    fn a_26934_every_short_ciphertext_does_not_open() {
        let key = [7u8; 32];
        for len in 0..=IV_LEN + TAG_LEN {
            let data = vec![0u8; len];
            assert_eq!(
                open(&key, &data, Message::M4),
                Err(Error::Aead(Message::M4)),
                "{len}"
            );
        }
    }

    /// doc-9 R3, A_26932: each handshake draws its keys afresh from the operating system.
    #[test]
    fn ephemeral_keys_are_drawn_afresh_for_each_handshake() {
        let (a_point, a_key) = Ephemeral::generate().unwrap().public().unwrap();
        let (b_point, b_key) = Ephemeral::generate().unwrap().public().unwrap();
        assert_ne!(a_point, b_point);
        assert_ne!(a_key, b_key);
    }

    /// A_26937, RFC 5869: ss_e from both decapsulations equals what the encapsulating side
    /// derived.
    #[test]
    fn a_26937_both_kems_agree_on_the_shared_secret() {
        let client = Ephemeral::generate().unwrap();
        let (point, key) = client.public().unwrap();
        let ecdh_pk = ecdh_key(&point, KeyOf::ServerStatic).unwrap();
        let mlkem_pk = mlkem_key(&key, KeyOf::ServerStatic).unwrap();
        let sent = encapsulate(&ecdh_pk, &mlkem_pk).unwrap();
        let received = client.decapsulate(&sent.ecdh_ct, &sent.mlkem_ct).unwrap();
        assert_eq!(*received, *sent.ss);
    }
}
