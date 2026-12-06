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

//! The client of ZETA/ASL (gemSpec_Krypt 2.51.0, chapter 7), the VAU protocol on ML-KEM-768,
//! as a core without I/O (backlog doc-9 R4): the host posts the bytes and reads the answers,
//! the crate decides.
//!
//! - [`handshake`]: message 1 to 4 as states, each consuming the server's bytes and
//!   returning what to send ([`handshake::start`] is the beginning).
//! - [`verify`]: the checks of the server's signed keys (A_26938) against the TI's trust
//!   material, under enforce, warn or off.
//! - [`Session`]: the established channel, its records and counters.
//! - [`messages`]: the CBOR messages, read by a strict decoder of the crate's own, with no
//!   dependency (doc-9 R8).
//! - [`inner`]: the inner HTTP/1.1 request, with a length the server can tell (doc-9 R13).
//!
//! A host runs the handshake with any HTTP client:
//!
//! 1. `POST {base}/ASL`, `Content-Type: application/cbor`, message 1; the answer's status
//!    is 200, its `ZETA-ASL-CID` header and body go to [`handshake::AwaitingM2::receive_m2`].
//!    Any other status: [`messages::peer_error`].
//! 2. `GET {base}{cert_data_path}`, or the host's cache (A_26923), into
//!    [`handshake::AwaitingKeys::finish_keys`] with the clock.
//! 3. `POST {base}{cid}`, message 3; the answer into [`handshake::AwaitingM4::receive_m4`].
//! 4. Each request: [`inner::request`], [`Session::seal`], `POST {base}{cid}` with
//!    `Content-Type: application/octet-stream` and, outside production,
//!    [`Session::tracing_header`]; the answer into [`Session::open`].
//!
//! Differences to gematik's libasl (backlog doc-8): a peer's lengths are errors, never
//! panics; the ML-KEM key is checked (FIPS 203 §7.2); randomness comes from the operating
//! system at each use; the signed keys are checked here, not by a callback; the counters
//! belong to the session; secrets are wiped and never printed; CBOR is read strictly.

#![forbid(unsafe_code)]

mod cbor;
mod crypto;
mod error;
pub mod handshake;
pub mod inner;
pub mod messages;
mod session;
pub mod verify;

pub use error::{DecodeError, Error, ErrorCode, KeyOf, Message, PeerError, RecordDefect};
pub use session::{
    CONTENT_TYPE_RECORD, MIN_RECORD_LEN, Pending, RecordHeader, RecordParts, Sealed, Session,
    TRACING_HEADER,
};
pub use ti_types::{Tier, Timestamp};
