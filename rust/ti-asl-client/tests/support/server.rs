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

//! The server side of ZETA/ASL as the test's own unit, written apart from the crate: its
//! CBOR is written here, its keys are its own, and every part of what it sends can be
//! changed before it is sent, for the hostile servers of the tests.

use std::fmt::Write as _;
use std::time::Duration;

use aes_gcm::AesGcm;
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce};
use aes_gcm::aes::Aes256;
use hkdf::Hkdf;
use ml_kem::{Decapsulate, KeyExport, MlKem768, TryKeyInit};
use p256::ecdsa::signature::Signer as _;
use sha2::{Digest as _, Sha256};
use ti_asl_client::messages::{Message1, Message3, Message3Inner};

use super::pki::{self, Leaf, Pki, Status};

type Aes256Gcm = AesGcm<Aes256, U12>;

/// A CBOR value of the messages, written in shortest form with definite lengths, as
/// libasl's server writes them (serde_cbor over structs).
#[derive(Clone, Debug)]
pub enum V {
    Text(String),
    Bytes(Vec<u8>),
    Uint(u64),
    Bool(bool),
    Null,
    Map(Vec<(String, V)>),
    Array(Vec<V>),
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let major = major << 5;
    let bytes = n.to_be_bytes();
    match n {
        0..24 => out.push(major | bytes[7]),
        24..0x100 => out.extend_from_slice(&[major | 0x18, bytes[7]]),
        0x100..0x1_0000 => {
            out.push(major | 0x19);
            out.extend_from_slice(&bytes[6..]);
        }
        0x1_0000..0x1_0000_0000 => {
            out.push(major | 0x1a);
            out.extend_from_slice(&bytes[4..]);
        }
        _ => {
            out.push(major | 0x1b);
            out.extend_from_slice(&bytes);
        }
    }
}

impl V {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            V::Uint(n) => head(out, 0, *n),
            V::Bytes(b) => {
                head(out, 2, b.len() as u64);
                out.extend_from_slice(b);
            }
            V::Text(t) => {
                head(out, 3, t.len() as u64);
                out.extend_from_slice(t.as_bytes());
            }
            V::Array(items) => {
                head(out, 4, items.len() as u64);
                for item in items {
                    item.write(out);
                }
            }
            V::Map(entries) => {
                head(out, 5, entries.len() as u64);
                for (key, value) in entries {
                    V::Text(key.clone()).write(out);
                    value.write(out);
                }
            }
            V::Bool(false) => out.push(0xf4),
            V::Bool(true) => out.push(0xf5),
            V::Null => out.push(0xf6),
        }
    }

    /// The entry `key` of a map, to change it.
    pub fn get(&mut self, key: &str) -> &mut V {
        let V::Map(entries) = self else {
            panic!("not a map")
        };
        &mut entries.iter_mut().find(|(k, _)| k == key).unwrap().1
    }

    /// Drops the entry `key` of a map.
    pub fn remove(&mut self, key: &str) {
        let V::Map(entries) = self else {
            panic!("not a map")
        };
        entries.retain(|(k, _)| k != key);
    }
}

fn map(entries: Vec<(&str, V)>) -> V {
    V::Map(
        entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

fn text(t: &str) -> V {
    V::Text(t.to_owned())
}

/// A P-256 point as the messages carry it.
pub fn point(key: &p256::PublicKey) -> V {
    let sec1 = key.to_sec1_bytes();
    map(vec![
        ("crv", text("P-256")),
        ("x", V::Bytes(sec1[1..33].to_vec())),
        ("y", V::Bytes(sec1[33..65].to_vec())),
    ])
}

fn p256_key() -> p256::SecretKey {
    p256::SecretKey::from_bytes(&pki::new_key().as_nonzero_scalar().to_bytes()).unwrap()
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

fn hkdf<const N: usize>(ikm: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    Hkdf::<Sha256>::new(None, ikm)
        .expand(&[], &mut out)
        .unwrap();
    out
}

fn key(okm: &[u8], at: usize) -> [u8; 32] {
    okm[at..at + 32].try_into().unwrap()
}

fn gcm_seal(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut body = plaintext.to_vec();
    let tag = Aes256Gcm::new_from_slice(key)
        .unwrap()
        .encrypt_inout_detached(
            &Nonce::<Aes256Gcm>::from(*iv),
            aad,
            body.as_mut_slice().into(),
        )
        .unwrap();
    body.extend_from_slice(&tag);
    body
}

fn gcm_open(key: &[u8; 32], iv: &[u8], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let (body, tag) = sealed.split_at_checked(sealed.len().checked_sub(16)?)?;
    let mut body = body.to_vec();
    Aes256Gcm::new_from_slice(key)
        .unwrap()
        .decrypt_inout_detached(
            &Nonce::<Aes256Gcm>::try_from(iv).ok()?,
            aad,
            body.as_mut_slice().into(),
            &tag.try_into().ok()?,
        )
        .ok()?;
    Some(body)
}

/// A_26934: IV ‖ ciphertext ‖ tag under a fresh IV.
pub fn seal(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let iv = random::<12>();
    let mut out = iv.to_vec();
    out.extend_from_slice(&gcm_seal(key, &iv, &[], plaintext));
    out
}

fn open(key: &[u8; 32], data: &[u8]) -> Option<Vec<u8>> {
    let (iv, sealed) = data.split_at_checked(12)?;
    gcm_open(key, iv, &[], sealed)
}

/// How the signature over the signed keys is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureForm {
    /// `r ‖ s`, as libasl signs.
    Raw,
    /// DER, as ngx_pep signs with OpenSSL.
    Der,
}

/// A ZETA/ASL server: its semi-static keys, its PKI, and what it says about them.
pub struct Server {
    pub pki: Pki,
    ecdh: p256::SecretKey,
    mlkem: ml_kem::DecapsulationKey<MlKem768>,
    /// The inner map of the signed keys (A_26921), to change before it is signed.
    pub keys: V,
    pub signature: SignatureForm,
    /// The stapled OCSP response; `None` writes null.
    pub ocsp: Option<Vec<u8>>,
    pub cdv: u64,
    /// The CID it answers message 1 with.
    pub cid: String,
}

impl Server {
    /// A server whose every check holds.
    pub fn new() -> Server {
        Server::with_leaf(Leaf::default())
    }

    /// A server with a certificate made as `leaf` says.
    pub fn with_leaf(leaf: Leaf) -> Server {
        let pki = Pki::new(leaf);
        let ecdh = p256_key();
        let mlkem = ml_kem::DecapsulationKey::<MlKem768>::from_seed(random::<64>().into());
        let now = pki::now();
        let keys = map(vec![
            ("ECDH_PK", point(&ecdh.public_key())),
            (
                "ML-KEM-768_PK",
                V::Bytes(mlkem.encapsulation_key().to_bytes().to_vec()),
            ),
            ("iat", V::Uint(now - 60)),
            ("exp", V::Uint(now + 3600)),
            ("comment", text("ZETA/ASL test server")),
        ]);
        let ocsp = Some(pki.ocsp(Status::Good, Duration::from_mins(5)));
        Server {
            pki,
            ecdh,
            mlkem,
            keys,
            signature: SignatureForm::Der,
            ocsp,
            cdv: 1,
            cid: "/ASL/0d6c6e1c-4b3e-4a8a-b0d8-2b1c4f3e9a77".into(),
        }
    }

    /// A_26921: the signed public keys, as the server's map so that a test can change it.
    pub fn signed_keys(&self) -> V {
        let inner = self.keys.encode();
        let signature = self.pki.leaf.key.sign(&inner);
        let signature: p256::ecdsa::Signature = signature;
        let signature = match self.signature {
            SignatureForm::Raw => signature.to_bytes().to_vec(),
            SignatureForm::Der => signature.to_der().as_bytes().to_vec(),
        };
        map(vec![
            ("signed_pub_keys", V::Bytes(inner)),
            ("signature-ES256", V::Bytes(signature)),
            (
                "cert_hash",
                V::Bytes(Sha256::digest(&self.pki.leaf.der).to_vec()),
            ),
            ("cdv", V::Uint(self.cdv)),
            ("ocsp_response", self.ocsp.clone().map_or(V::Null, V::Bytes)),
        ])
    }

    /// A_26922: the CertData of the server's certificate.
    pub fn cert_data(&self) -> Vec<u8> {
        map(vec![
            ("cert", V::Bytes(self.pki.leaf.der.clone())),
            ("ca", V::Bytes(self.pki.ca.der.clone())),
            (
                "rca_chain",
                V::Array(vec![V::Bytes(self.pki.root.der.clone())]),
            ),
        ])
        .encode()
    }

    /// The CertData's path, as A_26922 names it.
    pub fn cert_data_path(&self) -> String {
        let mut path = String::from("/CertData.");
        for b in Sha256::digest(&self.pki.leaf.der) {
            write!(path, "{b:02x}").unwrap();
        }
        write!(path, "-{}", self.cdv).unwrap();
        path
    }

    /// A_26935: message 2 for `m1`, with `edit` applied to its map, whose `AEAD_ct` is
    /// still the plaintext signed keys' map (sealed after `edit` unless `edit` made it
    /// bytes).
    pub fn answer_m1_with(&self, m1: &[u8], edit: impl FnOnce(&mut V)) -> (Vec<u8>, Handshake) {
        let m1_message = Message1::decode(m1).unwrap();
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(&m1_message.ecdh_pk.x);
        sec1.extend_from_slice(&m1_message.ecdh_pk.y);
        let client = p256::PublicKey::from_sec1_bytes(&sec1).unwrap();
        let ephemeral = p256_key();
        let ecdh = p256::ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), client.as_affine());
        let client_kem =
            ml_kem::EncapsulationKey::<MlKem768>::new_from_slice(&m1_message.mlkem_pk[..]).unwrap();
        let (ct, kem) = client_kem.encapsulate_deterministic(&random::<32>().into());
        let mut ss_e = ecdh.raw_secret_bytes().to_vec();
        ss_e.extend_from_slice(&kem);
        let k1 = hkdf::<64>(&ss_e);
        let mut message = map(vec![
            ("MessageType", text("M2")),
            ("ECDH_ct", point(&ephemeral.public_key())),
            ("ML-KEM-768_ct", V::Bytes(ct.to_vec())),
            ("AEAD_ct", self.signed_keys()),
        ]);
        edit(&mut message);
        if let V::Map(_) = message.get("AEAD_ct") {
            let plaintext = message.get("AEAD_ct").encode();
            *message.get("AEAD_ct") = V::Bytes(seal(&key(&k1, 32), &plaintext));
        }
        let m2 = message.encode();
        (
            m2.clone(),
            Handshake {
                m1: m1.to_vec(),
                m2,
                ss_e,
                k1_c2s: key(&k1, 0),
            },
        )
    }

    pub fn answer_m1(&self, m1: &[u8]) -> (Vec<u8>, Handshake) {
        self.answer_m1_with(m1, |_| {})
    }
}

/// The server's state between message 2 and message 3.
#[derive(Debug)]
pub struct Handshake {
    m1: Vec<u8>,
    m2: Vec<u8>,
    ss_e: Vec<u8>,
    k1_c2s: [u8; 32],
}

/// Why the server refused message 3.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Inner,
    KeyConfirmation,
}

impl Handshake {
    /// A_26939, A_26940, A_26941: checks message 3 and writes message 4 with `edit`
    /// applied to the transcript hash it confirms; the channel's keys.
    pub fn answer_m3_with(
        self,
        server: &Server,
        m3: &[u8],
        edit: impl FnOnce(&mut Vec<u8>),
    ) -> Result<(Vec<u8>, Channel), Refused> {
        let message = Message3::decode(m3).map_err(|_| Refused::Inner)?;
        let inner = open(&self.k1_c2s, &message.aead_ct).ok_or(Refused::Inner)?;
        let inner = Message3Inner::decode(&inner).map_err(|_| Refused::Inner)?;
        // A_26937: this protocol version has neither replay protection nor sequence order.
        if inner.erp || inner.eso {
            return Err(Refused::Inner);
        }
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(&inner.ecdh_ct.x);
        sec1.extend_from_slice(&inner.ecdh_ct.y);
        let peer = p256::PublicKey::from_sec1_bytes(&sec1).map_err(|_| Refused::Inner)?;
        let ecdh = p256::ecdh::diffie_hellman(server.ecdh.to_nonzero_scalar(), peer.as_affine());
        let kem = server
            .mlkem
            .decapsulate_slice(&inner.mlkem_ct[..])
            .map_err(|_| Refused::Inner)?;
        let mut ss = self.ss_e.clone();
        ss.extend_from_slice(ecdh.raw_secret_bytes());
        ss.extend_from_slice(&kem);
        let k2 = hkdf::<160>(&ss);
        let client_hash = Sha256::new()
            .chain_update(&self.m1)
            .chain_update(&self.m2)
            .chain_update(&message.aead_ct)
            .finalize();
        let confirmed =
            open(&key(&k2, 0), &message.key_confirmation).ok_or(Refused::KeyConfirmation)?;
        if confirmed != client_hash.as_slice() {
            return Err(Refused::KeyConfirmation);
        }
        let mut transcript = Sha256::new()
            .chain_update(&self.m1)
            .chain_update(&self.m2)
            .chain_update(m3)
            .finalize()
            .to_vec();
        edit(&mut transcript);
        let m4 = map(vec![
            ("MessageType", text("M4")),
            (
                "AEAD_ct_key_confirmation",
                V::Bytes(seal(&key(&k2, 64), &transcript)),
            ),
        ])
        .encode();
        Ok((
            m4,
            Channel {
                c2s: key(&k2, 32),
                s2c: key(&k2, 96),
                key_id: key(&k2, 128),
            },
        ))
    }

    pub fn answer_m3(self, server: &Server, m3: &[u8]) -> Result<(Vec<u8>, Channel), Refused> {
        self.answer_m3_with(server, m3, |_| {})
    }
}

/// The server's side of an established channel.
pub struct Channel {
    pub c2s: [u8; 32],
    pub s2c: [u8; 32],
    pub key_id: [u8; 32],
}

impl Channel {
    /// A_26928: opens a request record, its request counter and plaintext.
    pub fn open_request(&self, record: &[u8]) -> Option<(u64, Vec<u8>)> {
        let header = record.get(..43)?;
        if header[0] != 2 || header[2] != 1 || header[11..43] != self.key_id {
            return None;
        }
        let counter = u64::from_be_bytes(header[3..11].try_into().ok()?);
        let plaintext = gcm_open(&self.c2s, record.get(43..55)?, header, record.get(55..)?)?;
        Some((counter, plaintext))
    }

    /// A_26930: a response record for request `counter`, environment byte `environment`.
    pub fn respond(&self, environment: u8, counter: u64, plaintext: &[u8]) -> Vec<u8> {
        let mut record = vec![2, environment, 2];
        record.extend_from_slice(&counter.to_be_bytes());
        record.extend_from_slice(&self.key_id);
        let mut iv = random::<12>();
        iv[4..].copy_from_slice(&counter.to_be_bytes());
        let header = record.clone();
        record.extend_from_slice(&iv);
        record.extend_from_slice(&gcm_seal(&self.s2c, &iv, &header, plaintext));
        record
    }
}
