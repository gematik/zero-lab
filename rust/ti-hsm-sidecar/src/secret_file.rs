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

//! The start check of servers.md rule 27 on a secret file's mode, for `ti-hsm-pkcs11-sidecar`'s PIN and
//! TLS key and for the key files `hsm-provision` imports.

use std::path::Path;

/// The start check of servers.md rule 27 for a secret file with permission bits `mode`:
/// one that group or others can write is refused, as someone other than the platform could
/// have replaced it; one that others can read is the warning returned, as Kubernetes' `0644`
/// without `defaultMode` and a Compose file secret are. Neither says anything of the content.
///
/// # Errors
///
/// The refusal, naming the file and its mode.
pub fn secret_mode(path: &Path, mode: u32) -> Result<Option<String>, String> {
    let perm = mode & 0o777;
    if perm & 0o022 != 0 {
        return Err(format!(
            "{}: mode {perm:#05o} lets group or others write the secret file (servers.md rule 27)",
            path.display()
        ));
    }
    Ok((perm & 0o004 != 0).then(|| format!("{perm:#05o}")))
}
