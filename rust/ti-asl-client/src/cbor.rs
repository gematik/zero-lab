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

//! A strict CBOR (RFC 8949) reader and writer, for the shapes of ZETA/ASL's messages only.
//!
//! The reader takes one data item and nothing after it, in the preferred serialization of
//! RFC 8949 §4.2.1 for every head: definite lengths, arguments in their shortest form. It
//! refuses tags, floats, `undefined` and the other simple values, text that is not UTF-8,
//! duplicate map keys and anything nested or sized beyond the bounds below (backlog doc-9
//! R8): a lenient decoder is what doc-8 found in libasl. Map keys may come in any order:
//! libasl writes them in its structs' order, not in RFC 8949 §4.2.1's.
//!
//! Every length is checked against the bytes that remain before anything is taken or
//! allocated, so a peer's declared length never sizes a buffer.

use crate::error::DecodeError;

/// The largest CBOR message read: the handshake messages are below 3 KiB, a CertData holds a
/// few certificates of about 1 KiB each, an error a few short pairs.
pub const MAX_MESSAGE: usize = 64 * 1024;

/// How deep items may nest: the messages go three levels deep; the attributes a client must
/// ignore (A_26921, A_26924) get room beyond that, but not without bound.
const MAX_DEPTH: usize = 16;

/// How many items one message may hold in all, map keys included.
const MAX_ITEMS: usize = 1024;

/// A decoded data item. Byte and text strings borrow from the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value<'a> {
    Uint(u64),
    /// A negative integer, `-1 - n`.
    Nint(u64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Value<'a>>),
    Map(Vec<(Value<'a>, Value<'a>)>),
    Bool(bool),
    Null,
}

const MAJOR_UINT: u8 = 0;
const MAJOR_NINT: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_TAG: u8 = 6;
const MAJOR_SIMPLE: u8 = 7;

const FALSE: u8 = 20;
const TRUE: u8 = 21;
const NULL: u8 = 22;

/// Decodes `data` as exactly one data item.
pub(crate) fn decode(data: &[u8]) -> Result<Value<'_>, DecodeError> {
    if data.len() > MAX_MESSAGE {
        return Err(DecodeError::Limit);
    }
    let mut reader = Reader {
        data,
        pos: 0,
        items: 0,
    };
    let value = reader.value(0)?;
    if reader.pos != data.len() {
        return Err(DecodeError::TrailingBytes);
    }
    Ok(value)
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    items: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: u64) -> Result<&'a [u8], DecodeError> {
        let n = usize::try_from(n).map_err(|_| DecodeError::Malformed)?;
        let end = self.pos.checked_add(n).ok_or(DecodeError::Malformed)?;
        let slice = self.data.get(self.pos..end).ok_or(DecodeError::Malformed)?;
        self.pos = end;
        Ok(slice)
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    /// The major type and argument of the next head, the argument in its shortest form.
    fn head(&mut self) -> Result<(u8, u8, u64), DecodeError> {
        let initial = *self.take(1)?.first().ok_or(DecodeError::Malformed)?;
        let major = initial >> 5;
        let info = initial & 0x1f;
        let (argument, minimum) = match info {
            0..=23 => return Ok((major, info, u64::from(info))),
            24 => (self.uint_bytes::<1>()?, 24),
            25 => (self.uint_bytes::<2>()?, 0x100),
            26 => (self.uint_bytes::<4>()?, 0x1_0000),
            27 => (self.uint_bytes::<8>()?, 0x1_0000_0000),
            31 => return Err(DecodeError::IndefiniteLength),
            _ => return Err(DecodeError::Malformed),
        };
        // RFC 8949 §4.2.1: the shortest head that holds the argument. For a simple value
        // the one-byte form holds 32 and above only, which the major type 7 arm refuses
        // anyway.
        if argument < minimum {
            return Err(DecodeError::NotShortest);
        }
        Ok((major, info, argument))
    }

    fn uint_bytes<const N: usize>(&mut self) -> Result<u64, DecodeError> {
        let bytes = self.take(N as u64)?;
        Ok(bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
    }

    fn count(&mut self) -> Result<(), DecodeError> {
        self.items = self.items.checked_add(1).ok_or(DecodeError::Limit)?;
        if self.items > MAX_ITEMS {
            return Err(DecodeError::Limit);
        }
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<Value<'a>, DecodeError> {
        if depth > MAX_DEPTH {
            return Err(DecodeError::Limit);
        }
        self.count()?;
        let (major, info, argument) = self.head()?;
        match major {
            MAJOR_UINT => Ok(Value::Uint(argument)),
            MAJOR_NINT => Ok(Value::Nint(argument)),
            MAJOR_BYTES => Ok(Value::Bytes(self.take(argument)?)),
            MAJOR_TEXT => core::str::from_utf8(self.take(argument)?)
                .map(Value::Text)
                .map_err(|_| DecodeError::Utf8),
            MAJOR_ARRAY => {
                // Each element takes at least one byte: a count beyond what is left is
                // malformed before any element is read.
                if argument > self.remaining() as u64 {
                    return Err(DecodeError::Malformed);
                }
                let mut items = Vec::new();
                for _ in 0..argument {
                    items.push(self.value(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            MAJOR_MAP => {
                if argument.saturating_mul(2) > self.remaining() as u64 {
                    return Err(DecodeError::Malformed);
                }
                let mut pairs: Vec<(Value<'a>, Value<'a>)> = Vec::new();
                let mut keys: Vec<&'a [u8]> = Vec::new();
                for _ in 0..argument {
                    let start = self.pos;
                    let key = self.value(depth + 1)?;
                    // The encoding is canonical, so equal keys have equal bytes.
                    let raw = self
                        .data
                        .get(start..self.pos)
                        .ok_or(DecodeError::Malformed)?;
                    if keys.contains(&raw) {
                        return Err(DecodeError::DuplicateKey);
                    }
                    keys.push(raw);
                    let value = self.value(depth + 1)?;
                    pairs.push((key, value));
                }
                Ok(Value::Map(pairs))
            }
            MAJOR_TAG => Err(DecodeError::Tag),
            MAJOR_SIMPLE => match info {
                FALSE => Ok(Value::Bool(false)),
                TRUE => Ok(Value::Bool(true)),
                NULL => Ok(Value::Null),
                _ => Err(DecodeError::SimpleValue),
            },
            _ => Err(DecodeError::Malformed),
        }
    }
}

/// A map of the messages: text keys, the ones a message names taken out by name.
pub(crate) struct Object<'a> {
    pairs: Vec<(&'a str, Value<'a>)>,
}

/// Whether a map may hold keys its message does not name.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unknown {
    Refuse,
    /// A_26921 (the keys' attributes), A_26924 (an error's pairs): a client ignores what it
    /// does not know.
    Ignore,
}

impl<'a> Object<'a> {
    /// The map `value`, whose keys must all be text and, unless `unknown` says otherwise,
    /// among `known`.
    pub(crate) fn new(
        value: Value<'a>,
        known: &[&str],
        unknown: Unknown,
    ) -> Result<Object<'a>, DecodeError> {
        let Value::Map(pairs) = value else {
            return Err(DecodeError::WrongType("map"));
        };
        let mut kept = Vec::new();
        for (key, value) in pairs {
            let Value::Text(key) = key else {
                return Err(DecodeError::WrongType("map key"));
            };
            if known.contains(&key) {
                kept.push((key, value));
            } else if unknown == Unknown::Refuse {
                return Err(DecodeError::UnknownKey);
            }
        }
        Ok(Object { pairs: kept })
    }

    fn take(&mut self, key: &'static str) -> Option<Value<'a>> {
        let at = self.pairs.iter().position(|(k, _)| *k == key)?;
        Some(self.pairs.swap_remove(at).1)
    }

    pub(crate) fn required(&mut self, key: &'static str) -> Result<Value<'a>, DecodeError> {
        self.take(key).ok_or(DecodeError::MissingKey(key))
    }

    pub(crate) fn bytes(&mut self, key: &'static str) -> Result<&'a [u8], DecodeError> {
        match self.required(key)? {
            Value::Bytes(b) => Ok(b),
            _ => Err(DecodeError::WrongType(key)),
        }
    }

    /// A byte string of exactly `N` bytes.
    pub(crate) fn fixed<const N: usize>(
        &mut self,
        key: &'static str,
    ) -> Result<[u8; N], DecodeError> {
        self.bytes(key)?
            .try_into()
            .map_err(|_| DecodeError::WrongLength(key))
    }

    /// A byte string, or `null`, which counts as absent: libasl writes `ocsp_response` as
    /// null where it has none (doc-9 R8).
    pub(crate) fn nullable_bytes(
        &mut self,
        key: &'static str,
    ) -> Result<Option<&'a [u8]>, DecodeError> {
        match self.take(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bytes(b)) => Ok(Some(b)),
            Some(_) => Err(DecodeError::WrongType(key)),
        }
    }

    pub(crate) fn text(&mut self, key: &'static str) -> Result<&'a str, DecodeError> {
        match self.required(key)? {
            Value::Text(t) => Ok(t),
            _ => Err(DecodeError::WrongType(key)),
        }
    }

    pub(crate) fn uint(&mut self, key: &'static str) -> Result<u64, DecodeError> {
        match self.required(key)? {
            Value::Uint(n) => Ok(n),
            _ => Err(DecodeError::WrongType(key)),
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn bool(&mut self, key: &'static str) -> Result<bool, DecodeError> {
        match self.required(key)? {
            Value::Bool(b) => Ok(b),
            _ => Err(DecodeError::WrongType(key)),
        }
    }

    pub(crate) fn array(&mut self, key: &'static str) -> Result<Vec<Value<'a>>, DecodeError> {
        match self.required(key)? {
            Value::Array(items) => Ok(items),
            _ => Err(DecodeError::WrongType(key)),
        }
    }
}

/// Writes data items in the preferred serialization: shortest heads, definite lengths.
#[derive(Default)]
pub(crate) struct Writer {
    out: Vec<u8>,
}

impl Writer {
    pub(crate) fn finish(self) -> Vec<u8> {
        self.out
    }

    fn head(&mut self, major: u8, argument: u64) {
        let major = major << 5;
        // The casts below take the bytes of an argument whose range the arm checked.
        #[allow(clippy::cast_possible_truncation)]
        match argument {
            0..=23 => self.out.push(major | argument as u8),
            24..=0xff => self.out.extend_from_slice(&[major | 0x18, argument as u8]),
            0x100..=0xffff => {
                self.out.push(major | 0x19);
                self.out.extend_from_slice(&(argument as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                self.out.push(major | 0x1a);
                self.out.extend_from_slice(&(argument as u32).to_be_bytes());
            }
            _ => {
                self.out.push(major | 0x1b);
                self.out.extend_from_slice(&argument.to_be_bytes());
            }
        }
    }

    pub(crate) fn map(&mut self, pairs: usize) -> &mut Self {
        self.head(MAJOR_MAP, pairs as u64);
        self
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn array(&mut self, items: usize) -> &mut Self {
        self.head(MAJOR_ARRAY, items as u64);
        self
    }

    pub(crate) fn text(&mut self, text: &str) -> &mut Self {
        self.head(MAJOR_TEXT, text.len() as u64);
        self.out.extend_from_slice(text.as_bytes());
        self
    }

    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.head(MAJOR_BYTES, bytes.len() as u64);
        self.out.extend_from_slice(bytes);
        self
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn uint(&mut self, n: u64) -> &mut Self {
        self.head(MAJOR_UINT, n);
        self
    }

    pub(crate) fn bool(&mut self, b: bool) -> &mut Self {
        self.out
            .push((MAJOR_SIMPLE << 5) | if b { TRUE } else { FALSE });
        self
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn null(&mut self) -> &mut Self {
        self.out.push((MAJOR_SIMPLE << 5) | NULL);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(data: &[u8]) -> DecodeError {
        decode(data).expect_err("refused")
    }

    /// RFC 8949 §4.2.1: an argument in a longer head than it needs is refused, at every width.
    #[test]
    fn rfc_8949_4_2_1_arguments_in_a_longer_head_are_refused() {
        for data in [
            &[0x18, 0x17][..],
            &[0x19, 0x00, 0xff],
            &[0x1a, 0x00, 0x00, 0xff, 0xff],
            &[0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
            &[0x58, 0x01, 0xaa],
            &[0x78, 0x01, 0x61],
            &[0x98, 0x00],
            &[0xb8, 0x00],
        ] {
            assert_eq!(refused(data), DecodeError::NotShortest, "{data:02x?}");
        }
        assert_eq!(decode(&[0x18, 0x18]), Ok(Value::Uint(24)));
        assert_eq!(decode(&[0x19, 0x01, 0x00]), Ok(Value::Uint(256)));
    }

    /// RFC 8949 §4.2.1: indefinite lengths are refused for strings, arrays and maps, and a
    /// stray break too.
    #[test]
    fn rfc_8949_4_2_1_indefinite_lengths_are_refused() {
        for data in [
            &[0x5f, 0x41, 0x00, 0xff][..],
            &[0x7f, 0x61, 0x61, 0xff],
            &[0x9f, 0x01, 0xff],
            &[0xbf, 0x61, 0x61, 0x01, 0xff],
            &[0xff],
        ] {
            assert_eq!(refused(data), DecodeError::IndefiniteLength, "{data:02x?}");
        }
    }

    /// Tags, floats, `undefined` and the other simple values are refused, wherever they
    /// stand.
    #[test]
    fn tags_floats_and_simple_values_are_refused() {
        assert_eq!(refused(&[0xc1, 0x00]), DecodeError::Tag);
        assert_eq!(refused(&[0xa1, 0x61, 0x61, 0xc0, 0x60]), DecodeError::Tag);
        for data in [
            &[0xf7][..],
            &[0xf0],
            &[0xf8, 0x20],
            &[0xf9, 0x3c, 0x00],
            &[0xfa, 0x3f, 0x80, 0x00, 0x00],
            &[0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0],
        ] {
            assert!(
                matches!(
                    refused(data),
                    DecodeError::SimpleValue | DecodeError::NotShortest
                ),
                "{data:02x?}"
            );
        }
    }

    /// A key that occurs twice is refused, also when the map is not one of the messages'.
    #[test]
    fn duplicate_keys_are_refused() {
        assert_eq!(
            refused(&[0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02]),
            DecodeError::DuplicateKey
        );
        assert_eq!(
            refused(&[0xa2, 0x01, 0x01, 0x01, 0x02]),
            DecodeError::DuplicateKey
        );
    }

    /// One item and nothing after it.
    #[test]
    fn trailing_bytes_are_refused() {
        assert_eq!(refused(&[0x01, 0x00]), DecodeError::TrailingBytes);
        assert_eq!(refused(&[0xa0, 0xa0]), DecodeError::TrailingBytes);
    }

    /// A length beyond the bytes that remain is malformed, and allocates nothing for it.
    #[test]
    fn declared_lengths_beyond_the_input_are_refused() {
        for data in [
            &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
            &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0xbb, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0x42, 0x00],
            &[0x82, 0x00],
            &[0xa1, 0x00],
            &[],
        ] {
            assert_eq!(refused(data), DecodeError::Malformed, "{data:02x?}");
        }
    }

    /// Nesting, item count and message size are bounded.
    #[test]
    fn nesting_items_and_size_are_bounded() {
        let deep = [vec![0x81; MAX_DEPTH + 1], vec![0x00]].concat();
        assert_eq!(refused(&deep), DecodeError::Limit);
        let ok = [vec![0x81; MAX_DEPTH], vec![0x00]].concat();
        assert!(decode(&ok).is_ok());
        // 1023 elements and their array are the 1024 items a message may hold.
        let array = |n: u16| {
            let mut data = vec![0x99];
            data.extend_from_slice(&n.to_be_bytes());
            data.extend(core::iter::repeat_n(0x00, usize::from(n)));
            data
        };
        assert!(decode(&array(1023)).is_ok());
        assert_eq!(refused(&array(1024)), DecodeError::Limit);
        let mut big = vec![0x5a, 0x00, 0x01, 0x00, 0x00];
        big.extend(core::iter::repeat_n(0x00, 0x1_0000));
        assert_eq!(refused(&big), DecodeError::Limit);
    }

    /// Text must be UTF-8.
    #[test]
    fn text_that_is_not_utf8_is_refused() {
        assert_eq!(refused(&[0x62, 0xc3, 0x28]), DecodeError::Utf8);
    }

    /// What the writer writes, the reader reads back as written.
    #[test]
    fn the_writer_writes_shortest_heads_the_reader_takes() {
        for n in [
            0,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            let mut w = Writer::default();
            w.uint(n);
            let data = w.finish();
            assert_eq!(decode(&data), Ok(Value::Uint(n)), "{n}");
        }
        let mut w = Writer::default();
        w.map(2).text("a").bytes(&[1, 2]).text("b").array(2);
        w.bool(true).null();
        let data = w.finish();
        assert_eq!(
            decode(&data),
            Ok(Value::Map(vec![
                (Value::Text("a"), Value::Bytes(&[1, 2])),
                (
                    Value::Text("b"),
                    Value::Array(vec![Value::Bool(true), Value::Null])
                ),
            ]))
        );
    }
}
