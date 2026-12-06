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

//! The established channel (gemSpec_Krypt 7.2): requests sealed under K2_c2s_app_data,
//! responses opened under K2_s2c_app_data.
//!
//! The session owns its counters (doc-9 R6, backlog doc-8 finding 7): the encryption
//! counter that makes each IV unique under the key and the request counter a response must
//! repeat. Both are taken atomically, so concurrent requests of one session never share an
//! IV, and neither can be read back, set or copied by a caller: a [`Session`] is not
//! `Clone`, and the counter a response must carry travels in a [`Pending`] that only
//! [`Session::seal`] makes and only [`Session::open`] consumes.
//!
//! ```compile_fail
//! fn copy(session: &ti_asl_client::Session) -> ti_asl_client::Session {
//!     session.clone()
//! }
//! ```
//!
//! ```compile_fail
//! let pending = ti_asl_client::Pending { counter: 1 };
//! ```

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use base64ct::{Base64, Encoding as _};
use ti_types::Tier;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::crypto::{self, IV_LEN, Key, TAG_LEN};
use crate::error::{Error, Message, RecordDefect};
use crate::verify::KeyReport;

/// A_26927: the record's version byte.
const VERSION: u8 = 0x02;
/// A_26927: a record of the client.
const REQUEST: u8 = 0x01;
/// A_26930: a record of the server.
const RESPONSE: u8 = 0x02;
/// A_26927: version, PU/nonPU, direction, request counter, KeyID.
const HEADER_LEN: usize = 1 + 1 + 1 + 8 + 32;
/// A_26928, A_26931, doc-9 R1: header, IV, at least one byte of ciphertext and the tag.
pub const MIN_RECORD_LEN: usize = HEADER_LEN + IV_LEN + 1 + TAG_LEN;

/// A_26927: the media type of records, both ways.
pub const CONTENT_TYPE_RECORD: &str = "application/octet-stream";
/// A_26942: the request header that discloses the session's keys outside production.
pub const TRACING_HEADER: &str = "ZETA-ASL-nonPU-Tracing";
/// A 256-bit key in padded Base64.
const BASE64_KEY_LEN: usize = 44;

/// An open ZETA/ASL channel.
#[derive(ZeroizeOnDrop)]
pub struct Session {
    #[zeroize(skip)]
    tier: Tier,
    #[zeroize(skip)]
    cid: String,
    #[zeroize(skip)]
    key_id: [u8; 32],
    app_c2s: Key,
    app_s2c: Key,
    #[zeroize(skip)]
    encryption_counter: AtomicU64,
    #[zeroize(skip)]
    request_counter: AtomicU64,
    #[zeroize(skip)]
    report: KeyReport,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("tier", &self.tier)
            .field("cid", &self.cid)
            .finish_non_exhaustive()
    }
}

/// A request sealed by [`Session::seal`]: the record to post, and what its response is
/// opened with.
#[derive(Debug)]
pub struct Sealed {
    /// The record, `header ‖ IV ‖ ciphertext ‖ tag` (A_26927).
    pub record: Vec<u8>,
    /// What the response must answer.
    pub pending: Pending,
}

/// The request counter a response must carry (A_26931). Made only by [`Session::seal`],
/// consumed by [`Session::open`]: a response is opened once, for its own request.
#[derive(Debug, PartialEq, Eq)]
pub struct Pending {
    counter: u64,
}

impl Pending {
    fn into_counter(self) -> u64 {
        self.counter
    }
}

/// The header of a record as the peer wrote it (A_26927, A_26930), read without judging it:
/// [`Session::open`] checks each field against the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordHeader {
    /// The version byte, 2.
    pub version: u8,
    /// 1 for PU, 0 for nonPU.
    pub environment: u8,
    /// 1 for a request, 2 for a response.
    pub direction: u8,
    /// The request counter.
    pub counter: u64,
    /// The KeyID of the keys it is sealed under.
    pub key_id: [u8; 32],
}

/// A record split into its parts.
pub struct RecordParts<'a> {
    /// The header, read.
    pub header: RecordHeader,
    /// The header's bytes, the associated data.
    pub aad: &'a [u8],
    /// The IV.
    pub iv: &'a [u8],
    /// Ciphertext and tag.
    pub sealed: &'a [u8],
}

impl RecordHeader {
    /// A_26931, doc-9 R1: reads a record's header and splits off IV and ciphertext; a record
    /// shorter than 72 bytes has none.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] with [`RecordDefect::Short`].
    pub fn decode(record: &[u8]) -> Result<RecordParts<'_>, Error> {
        let short = Error::Record(RecordDefect::Short);
        if record.len() < MIN_RECORD_LEN {
            return Err(short);
        }
        let (aad, rest) = record.split_at_checked(HEADER_LEN).ok_or(short.clone())?;
        let (iv, sealed) = rest.split_at_checked(IV_LEN).ok_or(short.clone())?;
        let (Some(&[version, environment, direction]), Some(counter), Some(key_id)) = (
            aad.first_chunk::<3>(),
            aad.get(3..11).and_then(|c| <[u8; 8]>::try_from(c).ok()),
            aad.get(11..).and_then(|k| <[u8; 32]>::try_from(k).ok()),
        ) else {
            return Err(short);
        };
        Ok(RecordParts {
            header: RecordHeader {
                version,
                environment,
                direction,
                counter: u64::from_be_bytes(counter),
                key_id,
            },
            aad,
            iv,
            sealed,
        })
    }
}

impl Session {
    pub(crate) fn new(
        tier: Tier,
        cid: String,
        key_id: [u8; 32],
        app_c2s: Key,
        app_s2c: Key,
        report: KeyReport,
    ) -> Session {
        Session {
            tier,
            cid,
            key_id,
            app_c2s,
            app_s2c,
            encryption_counter: AtomicU64::new(0),
            request_counter: AtomicU64::new(0),
            report,
        }
    }

    /// A_26936: the channel's path, where every record is posted.
    pub fn cid(&self) -> &str {
        &self.cid
    }

    /// The KeyID of the session's keys (A_26937), which is not confidential.
    pub fn key_id(&self) -> &[u8; 32] {
        &self.key_id
    }

    /// The report of the checks of A_26938 made during the handshake.
    pub fn key_report(&self) -> &KeyReport {
        &self.report
    }

    fn environment(&self) -> u8 {
        match self.tier {
            Tier::Prod => 1,
            Tier::NonProd => 0,
        }
    }

    /// A_26926, A_26927: the next value of `counter`, from 1. A spent counter is an error,
    /// never a value used twice.
    fn next(counter: &AtomicU64) -> Result<u64, Error> {
        counter
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_add(1))
            .map(|previous| previous + 1)
            .map_err(|_| Error::CounterExhausted)
    }

    /// A_26927: seals `plaintext`, one inner HTTP/1.1 request, as the next record. Each
    /// call takes the next request counter and the next encryption counter, whether or not
    /// the record is ever sent (A_26926).
    ///
    /// # Errors
    ///
    /// [`Error::Framing`] for an empty plaintext, whose record would be shorter than the
    /// 72 bytes A_26928 asks of one; [`Error::CounterExhausted`], [`Error::Random`].
    pub fn seal(&self, plaintext: &[u8]) -> Result<Sealed, Error> {
        if plaintext.is_empty() {
            return Err(Error::Framing("an empty request"));
        }
        let request = Self::next(&self.request_counter)?;
        let encryption = Self::next(&self.encryption_counter)?;
        let mut record = Vec::with_capacity(MIN_RECORD_LEN + plaintext.len());
        record.extend_from_slice(&[VERSION, self.environment(), REQUEST]);
        record.extend_from_slice(&request.to_be_bytes());
        record.extend_from_slice(&self.key_id);
        // A_26927: IV = a ‖ counter, a 32 random bits; the counter big-endian, as libasl
        // writes it (doc-5). The counter alone keeps IVs apart under the key.
        let mut iv = [0u8; IV_LEN];
        iv[..4].copy_from_slice(crypto::random::<4>()?.as_slice());
        iv[4..].copy_from_slice(&encryption.to_be_bytes());
        record.extend_from_slice(&iv);
        let header: [u8; HEADER_LEN] = record
            .get(..HEADER_LEN)
            .and_then(|h| h.try_into().ok())
            .ok_or(Error::Primitive)?;
        crypto::seal_into(&self.app_c2s, &iv, &header, plaintext, &mut record)?;
        Ok(Sealed {
            record,
            pending: Pending { counter: request },
        })
    }

    /// A_26931: checks the server's record against the request `pending` stands for, and
    /// opens it: the inner HTTP/1.1 response.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] for a record that fails a check, [`Error::Aead`] for one that
    /// does not open.
    pub fn open(&self, pending: Pending, record: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let expected = pending.into_counter();
        let parts = RecordHeader::decode(record)?;
        let header = parts.header;
        let defect = if header.version != VERSION {
            Some(RecordDefect::Version)
        } else if header.environment != self.environment() {
            Some(RecordDefect::Environment)
        } else if header.direction != RESPONSE {
            Some(RecordDefect::NotAResponse)
        // A_26931: without this a response swapped or replayed from another request of the
        // same session opens under the same key and passes for this one's.
        } else if header.counter != expected {
            Some(RecordDefect::Counter)
        } else if header.key_id != self.key_id {
            Some(RecordDefect::KeyId)
        } else {
            None
        };
        if let Some(defect) = defect {
            return Err(Error::Record(defect));
        }
        crypto::open_parts(
            &self.app_s2c,
            parts.iv,
            parts.aad,
            parts.sealed,
            Message::Record,
        )
    }

    /// A_26942, doc-9 R11: the value of the tracing header outside production,
    /// `base64(K2_c2s_app_data) base64(K2_s2c_app_data)`; `None` in production, which never
    /// sends it (A_26943).
    pub fn tracing_header(&self) -> Option<Zeroizing<String>> {
        match self.tier {
            Tier::Prod => None,
            Tier::NonProd => {
                // Each key is written into a wiped buffer, and the value is sized once, so
                // that no reallocation leaves a copy of a key behind.
                let mut value = Zeroizing::new(String::with_capacity(2 * BASE64_KEY_LEN + 1));
                let mut buffer = Zeroizing::new([0u8; BASE64_KEY_LEN]);
                for (i, key) in [&self.app_c2s, &self.app_s2c].into_iter().enumerate() {
                    if i > 0 {
                        value.push(' ');
                    }
                    value.push_str(Base64::encode(key.as_slice(), buffer.as_mut_slice()).ok()?);
                }
                Some(value)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Arc;

    use super::*;
    use crate::error::ErrorCode;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key(text: &str) -> [u8; 32] {
        hex(text).try_into().unwrap()
    }

    // libasl's published known-answer vectors (`client.rs`, `it_encrypts_request`,
    // `it_decrypts_response`): the symmetric AES-256-GCM keys of a third party's test
    // session, no private key. They stay inline because the records below are sealed under
    // exactly these keys, the only bytes of libasl's record layer the tests can open.
    const KEY_ID: &str = "062f1873787311d017de56d12751af016cb61e5bbf4ea94d5bdbae4d7045e9ba";
    const C2S: &str = "39b357fb5ec83760a36d78a422878dbff8835efb4d22a7b0220b72c366083ffa";
    const S2C: &str = "990c4da873c114edc636dd488a2f7e287365231892c89d8c7dbf4935de98545a";
    const LIBASL_REQUEST: &str = "0200010000000000000001062f1873787311d017de56d12751af016cb61e5bbf4ea94d5bdbae4d7045e9ba8c1500aa0000000000000001ee713342cd6ba9f355ac7625e5bc39cfa63c5398c0c806a441b1eb";
    const LIBASL_RESPONSE: &str = "0200020000000000000001062f1873787311d017de56d12751af016cb61e5bbf4ea94d5bdbae4d7045e9badba00c010000000000000001a2269632e2c82216797e1706ebb683f655df12b73656592368a7d3aaab4faa81ec";

    fn pending(counter: u64) -> Pending {
        Pending { counter }
    }

    fn libasl_session() -> Session {
        session(key(C2S), key(S2C))
    }

    fn session(c2s: [u8; 32], s2c: [u8; 32]) -> Session {
        Session::new(
            Tier::NonProd,
            "/ASL/test".into(),
            key(KEY_ID),
            Zeroizing::new(c2s),
            Zeroizing::new(s2c),
            crate::verify::new_report(),
        )
    }

    /// A record as a server writes it: `header`, an IV, the plaintext sealed under `s2c`.
    fn response(header: &[u8; HEADER_LEN], s2c: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
        let mut record = header.to_vec();
        let iv = [9u8; IV_LEN];
        record.extend_from_slice(&iv);
        crypto::seal_into(s2c, &iv, header, plaintext, &mut record).unwrap();
        record
    }

    fn header(environment: u8, direction: u8, counter: u64, key_id: &[u8; 32]) -> [u8; HEADER_LEN] {
        let mut header = [0u8; HEADER_LEN];
        header[0] = VERSION;
        header[1] = environment;
        header[2] = direction;
        header[3..11].copy_from_slice(&counter.to_be_bytes());
        header[11..].copy_from_slice(key_id);
        header
    }

    /// A_26927: a request is laid out as libasl lays it out: libasl's own request opens
    /// under its header and the session's key, and the client's first record has the same
    /// header, an IV that ends in the encryption counter 1, and the same length.
    #[test]
    fn a_26927_requests_are_laid_out_as_libasl_writes_them() {
        let expected = hex(LIBASL_REQUEST);
        let opened = crypto::open_parts(
            &key(C2S),
            &expected[HEADER_LEN..HEADER_LEN + IV_LEN],
            &expected[..HEADER_LEN],
            &expected[HEADER_LEN + IV_LEN..],
            Message::Record,
        )
        .unwrap();
        assert_eq!(opened.as_slice(), b"Hello World");

        let sealed = libasl_session().seal(b"Hello World").unwrap();
        assert_eq!(sealed.record.len(), expected.len());
        assert_eq!(sealed.record[..HEADER_LEN], expected[..HEADER_LEN]);
        assert_eq!(
            sealed.record[HEADER_LEN + 4..HEADER_LEN + IV_LEN],
            1u64.to_be_bytes()
        );
        assert_eq!(sealed.pending, pending(1));
    }

    /// A_26931: libasl's response to request 1 opens.
    #[test]
    fn a_26931_a_libasl_response_opens() {
        let opened = libasl_session()
            .open(pending(1), &hex(LIBASL_RESPONSE))
            .unwrap();
        assert_eq!(opened.as_slice(), b"Right back at ya!");
    }

    /// A_26931, doc-9 R1: every record shorter than 72 bytes, 71 included, is refused as
    /// malformed (code 6), and none panics.
    #[test]
    fn a_26924_a_record_of_71_bytes_is_refused_with_code_6() {
        let session = libasl_session();
        let full = hex(LIBASL_RESPONSE);
        for len in 0..MIN_RECORD_LEN {
            let error = session.open(pending(1), &full[..len]).unwrap_err();
            assert_eq!(error, Error::Record(RecordDefect::Short), "{len}");
            assert_eq!(error.code(), Some(ErrorCode::BadFormat));
        }
    }

    /// A_26931: a response with another version, the other environment, the request's
    /// direction, another request's counter or another KeyID is refused with its code of
    /// A_26924, before any decryption.
    #[test]
    fn a_26931_each_header_field_of_a_response_is_checked() {
        let session = libasl_session();
        let s2c = key(S2C);
        let id = key(KEY_ID);
        let mut version = header(0, RESPONSE, 1, &id);
        version[0] = 0x01;
        let cases = [
            (version, RecordDefect::Version, ErrorCode::BadFormat),
            (
                header(1, RESPONSE, 1, &id),
                RecordDefect::Environment,
                ErrorCode::PuNonPuFailure,
            ),
            (
                header(0, REQUEST, 1, &id),
                RecordDefect::NotAResponse,
                ErrorCode::NotARequest,
            ),
            (
                header(0, RESPONSE, 2, &id),
                RecordDefect::Counter,
                ErrorCode::BadFormat,
            ),
            (
                header(0, RESPONSE, 1, &[0; 32]),
                RecordDefect::KeyId,
                ErrorCode::UnknownKeyId,
            ),
        ];
        for (header, defect, code) in cases {
            let error = session
                .open(pending(1), &response(&header, &s2c, b"x"))
                .unwrap_err();
            assert_eq!(error, Error::Record(defect));
            assert_eq!(error.code(), Some(code));
        }
        let good = response(&header(0, RESPONSE, 1, &id), &s2c, b"x");
        assert_eq!(session.open(pending(1), &good).unwrap().as_slice(), b"x");
    }

    /// A_26931: the header is the associated data; a changed response does not open (code 3).
    #[test]
    fn a_26931_a_changed_response_does_not_open() {
        let session = libasl_session();
        let mut record = hex(LIBASL_RESPONSE);
        let last = record.len() - 1;
        record[last] ^= 1;
        let error = session.open(pending(1), &record).unwrap_err();
        assert_eq!(error, Error::Aead(Message::Record));
        assert_eq!(error.code(), Some(ErrorCode::GcmFail));
    }

    /// doc-9 R6, A_26926: records sealed concurrently on one session never share an IV or
    /// a request counter.
    #[test]
    fn a_26926_concurrent_records_never_repeat_an_iv() {
        let session = Arc::new(session([1; 32], [2; 32]));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let session = Arc::clone(&session);
                std::thread::spawn(move || {
                    (0..500)
                        .map(|_| {
                            let sealed = session.seal(b"r").unwrap();
                            let iv: [u8; IV_LEN] = sealed.record[HEADER_LEN..HEADER_LEN + IV_LEN]
                                .try_into()
                                .unwrap();
                            (iv, sealed.pending.into_counter())
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut encryption = HashSet::new();
        let mut requests = HashSet::new();
        for thread in threads {
            for (iv, request) in thread.join().unwrap() {
                assert!(encryption.insert(<[u8; 8]>::try_from(&iv[4..]).unwrap()));
                assert!(requests.insert(request));
            }
        }
        assert_eq!(encryption.len(), 4000);
        assert_eq!(requests, (1..=4000).collect());
    }

    /// A_26927: the first 32 bits of a record's IV are random, not fixed per session.
    #[test]
    fn a_26927_the_iv_starts_with_random_bits() {
        let session = session([1; 32], [2; 32]);
        let prefixes: HashSet<[u8; 4]> = (0..4)
            .map(|_| {
                let record = session.seal(b"r").unwrap().record;
                record[HEADER_LEN..HEADER_LEN + 4].try_into().unwrap()
            })
            .collect();
        assert!(prefixes.len() > 1, "{prefixes:02x?}");
    }

    /// A_26928: a record carries at least one byte of ciphertext, so an empty request is
    /// refused rather than sealed into 71 bytes, and takes no counter.
    #[test]
    fn a_26928_an_empty_request_is_not_sealed() {
        let session = session([1; 32], [2; 32]);
        assert!(matches!(session.seal(b""), Err(Error::Framing(_))));
        let sealed = session.seal(b"r").unwrap();
        assert_eq!(sealed.record.len(), MIN_RECORD_LEN);
        assert_eq!(sealed.pending, pending(1));
    }

    /// doc-9 R6: a spent counter ends the session's records rather than repeating one.
    #[test]
    fn a_26926_a_spent_counter_is_an_error_not_a_repeat() {
        let session = session([1; 32], [2; 32]);
        session
            .encryption_counter
            .store(u64::MAX - 1, Ordering::SeqCst);
        assert!(session.seal(b"r").is_ok());
        assert_eq!(session.seal(b"r").unwrap_err(), Error::CounterExhausted);
        assert_eq!(session.seal(b"r").unwrap_err(), Error::CounterExhausted);
    }

    /// A_26942, A_26943, doc-9 R11: outside production the tracing header carries both
    /// application keys in Base64 and records say nonPU; in production there is no header
    /// and records say PU.
    #[test]
    fn a_26942_the_tracing_header_is_sent_outside_production_only() {
        let nonpu = session([0xfb; 32], [0x00; 32]);
        assert_eq!(
            nonpu.tracing_header().unwrap().as_str(),
            "+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/s= AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        );
        assert_eq!(nonpu.seal(b"r").unwrap().record[1], 0);
        let mut pu = session([1; 32], [2; 32]);
        pu.tier = Tier::Prod;
        assert!(pu.tracing_header().is_none());
        assert_eq!(pu.seal(b"r").unwrap().record[1], 1);
    }

    /// doc-9 R7: a session's `Debug` names its channel, never its keys.
    #[test]
    fn a_session_does_not_print_its_keys() {
        let session = session([0xab; 32], [0xcd; 32]);
        let printed = format!("{session:?} {:?}", session.seal(b"r").unwrap().pending);
        assert!(printed.contains("/ASL/test"), "{printed}");
        for needle in ["171", "205", "ab", "AB", "q6ur", "zc3N"] {
            assert!(!printed.contains(needle), "{printed}");
        }
    }
}
