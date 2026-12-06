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

//! Any bytes as a record of the server (A_26931), doc-9 R14: reading the header never
//! panics, and what it reads splits the record without losing a byte and leaves at least
//! one byte of ciphertext and the tag.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ti_asl_client::RecordHeader;

fuzz_target!(|data: &[u8]| {
    if let Ok(parts) = RecordHeader::decode(data) {
        assert_eq!(parts.aad.len() + parts.iv.len() + parts.sealed.len(), data.len());
        assert_eq!((parts.aad.len(), parts.iv.len()), (43, 12));
        assert!(parts.sealed.len() >= 17);
        assert_eq!(parts.header.counter.to_be_bytes(), parts.aad[3..11]);
    }
});
