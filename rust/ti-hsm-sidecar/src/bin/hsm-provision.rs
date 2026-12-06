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

//! `hsm-provision`, for development and tests only: initialises a software token with
//! TEST-ONLY PINs, puts on it each key of the keys file that is not there, and writes the
//! user PIN where `ti-hsm-pkcs11-sidecar` reads it. With a command after `--` it then runs that command
//! in its place, `ti-hsm-pkcs11-sidecar` in the simulator image, so that one entrypoint without a shell
//! provisions and serves. `ti-hsm-pkcs11-sidecar` itself makes no key (servers.md rule 17).
//!
//! Configured by the variables `ti-hsm-pkcs11-sidecar` reads, where they mean the same:
//! `HSM_SIDECAR_PKCS11_MODULE_PATH`, `HSM_SIDECAR_TOKEN_LABEL`, `HSM_SIDECAR_KEYS_PATH` and
//! `HSM_SIDECAR_USER_PIN_PATH`; and `HSM_PROVISION_SEED_PATH`, a file whose SHA-256 the keys
//! are derived from, so that every run with it has the same keys (without it they are made
//! at random); and `HSM_PROVISION_IMPORT_DIR`, a directory of `<key_id>.key.pem` (a PKCS#8
//! private key imported instead of one made or derived) and `<key_id>.crt.pem` (its
//! certificate, put beside the key for `GetCertificate`), for signing keys. The command gets `HSM_SIDECAR_PKCS11_MODULE_SHA256` of the module provisioned,
//! unless it is set.

use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cryptoki::types::AuthPin;
use sha2::Digest as _;
use ti_hsm_sidecar::provision::{self, Imports, Make};
use ti_hsm_sidecar::{Module, log, parse_keys};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match args.split_first() {
        None => None,
        Some((dashes, command)) if dashes == "--" && !command.is_empty() => Some(command),
        Some(_) => {
            eprintln!(
                "usage: hsm-provision [-- <command> [args…]]\n\
                 provisions the token, configured by HSM_SIDECAR_* and HSM_PROVISION_SEED_PATH,\n\
                 then runs the command in its place"
            );
            return ExitCode::from(2);
        }
    };
    match run(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error("provisioning failed", &[("error", e.into())]);
            ExitCode::FAILURE
        }
    }
}

fn var(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn run(command: Option<&[String]>) -> Result<(), String> {
    let module_path = PathBuf::from(var("HSM_SIDECAR_PKCS11_MODULE_PATH")?);
    let label = var("HSM_SIDECAR_TOKEN_LABEL")?;
    let keys_path = PathBuf::from(var("HSM_SIDECAR_KEYS_PATH")?);
    let pin_path = PathBuf::from(var("HSM_SIDECAR_USER_PIN_PATH")?);
    let keys = std::fs::read_to_string(&keys_path)
        .map_err(|e| format!("HSM_SIDECAR_KEYS_PATH {}: {e}", keys_path.display()))
        .and_then(|json| parse_keys(&json).map_err(|e| format!("HSM_SIDECAR_KEYS_PATH: {e}")))?;
    let imports = match std::env::var_os("HSM_PROVISION_IMPORT_DIR") {
        Some(dir) => {
            let (imports, warnings) = Imports::read(Path::new(&dir), &keys)
                .map_err(|e| format!("HSM_PROVISION_IMPORT_DIR: {e}"))?;
            for warning in warnings {
                log::warn(
                    "others can read a secret file (servers.md rule 27)",
                    &[("file", warning.into())],
                );
            }
            imports
        }
        None => Imports::default(),
    };
    let make = match std::env::var_os("HSM_PROVISION_SEED_PATH") {
        Some(path) => Make::Derived(seed(Path::new(&path))?),
        None => Make::Random,
    };

    // A connection to the HSM made while it starts may never answer a call (TASK-483), and a
    // call blocked in the module cannot be cancelled: the work on the token is bounded, and
    // past the bound the process ends and the Job starts it again.
    let (done, finished) = std::sync::mpsc::channel();
    let imported = imports.len();
    let (path, token_label, key_list) = (module_path.clone(), label.clone(), keys.clone());
    std::thread::spawn(move || {
        let result = (|| {
            let module = Module::load(&path)?;
            provision::token(&module, &token_label)?;
            let token = module.open(&token_label, &AuthPin::from(provision::USER_PIN))?;
            provision::keys_with(&token, &key_list, make, &imports)?;
            drop(token);
            // As in ti-hsm-pkcs11-sidecar: SoftHSM2 crashes in its exit handlers once unloaded after a
            // logout.
            std::mem::forget(module);
            Ok::<_, ti_hsm_sidecar::Error>(())
        })();
        let _ = done.send(result);
    });
    match finished.recv_timeout(TOKEN_TIMEOUT) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(format!("the HSM behind {}: {e}", module_path.display())),
        Err(_) => {
            return Err(format!(
                "the HSM did not answer within {} s: {} waits on it",
                TOKEN_TIMEOUT.as_secs(),
                module_path.display()
            ));
        }
    }
    write_pin(&pin_path)?;
    log::info(
        "token provisioned with TEST-ONLY PINs",
        &[
            ("token", (&label).into()),
            ("keys", keys.len().into()),
            ("imported", imported.into()),
            (
                "made",
                match make {
                    Make::Random => "at random",
                    Make::Derived(_) => "derived from HSM_PROVISION_SEED_PATH",
                }
                .into(),
            ),
        ],
    );

    let Some((program, args)) = command.and_then(<[String]>::split_first) else {
        return Ok(());
    };
    let mut child = std::process::Command::new(program);
    child.args(args);
    if std::env::var_os("HSM_SIDECAR_PKCS11_MODULE_SHA256").is_none() {
        let bytes =
            std::fs::read(&module_path).map_err(|e| format!("{}: {e}", module_path.display()))?;
        let hex =
            sha2::Sha256::digest(&bytes)
                .iter()
                .fold(String::with_capacity(64), |mut hex, b| {
                    use std::fmt::Write as _;
                    let _ = write!(hex, "{b:02x}");
                    hex
                });
        child.env("HSM_SIDECAR_PKCS11_MODULE_SHA256", hex);
    }
    Err(format!("{program}: {}", child.exec()))
}

/// How long provisioning may take on the token: initialising the module, which is where
/// p11-kit-client.so connects to the HSM, making the token and its keys.
const TOKEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The seed of derived keys: the SHA-256 of the file at `path`, of at least 16 bytes.
fn seed(path: &Path) -> Result<[u8; 32], String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("HSM_PROVISION_SEED_PATH {}: {e}", path.display()))?;
    if bytes.len() < 16 {
        return Err(format!(
            "HSM_PROVISION_SEED_PATH {}: a seed of at least 16 bytes",
            path.display()
        ));
    }
    Ok(sha2::Sha256::digest(&bytes).into())
}

/// Writes the TEST-ONLY user PIN to `path`, readable by its owner only (rule 27).
fn write_pin(path: &Path) -> Result<(), String> {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(provision::USER_PIN.as_bytes()))
        .map_err(|e| format!("HSM_SIDECAR_USER_PIN_PATH {}: {e}", path.display()))
}
