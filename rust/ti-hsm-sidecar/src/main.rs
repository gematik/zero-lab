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

//! `ti-hsm-pkcs11-sidecar`, the key provider sidecar: gematik's HSM proxy interface in its HTTP
//! mapping, on a Unix socket, every key reached over PKCS#11. Configured by its environment
//! (`config.rs`); built only with the `http` feature, its one transport.

mod config;

use std::process::ExitCode;

use config::Config;
use ti_hsm_sidecar::log;
use ti_hsm_sidecar::sidecar;

const NAME: &str = "ti-hsm-pkcs11-sidecar";

fn main() -> ExitCode {
    sidecar::main(NAME, || {
        let config = Config::from_vars(
            |name| std::env::var(name).ok(),
            |path| std::fs::read_to_string(path),
        )
        .map_err(|e| format!("the configuration is refused: {e}"))?;
        run(&config)
    })
}

/// The user PIN of `path`, without the line end an editor or `echo` leaves.
fn user_pin(path: &std::path::Path) -> Result<cryptoki::types::AuthPin, String> {
    let pin = String::from_utf8(
        sidecar::read_secret(path).map_err(|e| format!("HSM_SIDECAR_USER_PIN_PATH {e}"))?,
    )
    .map_err(|_| "HSM_SIDECAR_USER_PIN_PATH: the PIN is not UTF-8".to_owned())?;
    Ok(cryptoki::types::AuthPin::from(
        pin.trim_end_matches(['\n', '\r']),
    ))
}

fn run(config: &Config) -> Result<(), String> {
    use sha2::Digest as _;
    use std::sync::Arc;
    use ti_hsm_sidecar::{HsmProxy, Module, Pkcs11Backend};

    // Rule 7: what is loaded is what was measured. The file is hashed, then loaded by path
    // from a read-only mount, so the two cannot differ.
    let module =
        std::fs::read(&config.module).map_err(|e| format!("{}: {e}", config.module.display()))?;
    if sha2::Sha256::digest(&module).as_slice() != config.module_sha256 {
        return Err(format!(
            "{}: SHA-256 is not HSM_SIDECAR_PKCS11_MODULE_SHA256",
            config.module.display()
        ));
    }
    // Rule 7: the module loaded at run time is reported with the configuration.
    let pinned = config
        .module_sha256
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
            hex
        });
    let user_pin = user_pin(&config.user_pin)?;
    log::info(
        "opening the token",
        &[
            ("module", config.module.display().to_string().into()),
            ("token", (&config.token).into()),
            (
                "timeout_ms",
                sidecar::millis(config.common.start_timeout).into(),
            ),
        ],
    );
    // A module waits on its HSM without a bound of its own: p11-kit-client.so blocks in
    // C_Initialize, reading the RPC handshake, for as long as the far end of its connection
    // accepts and does not answer (TASK-483). A call blocked in a module cannot be cancelled
    // and the module not initialised again beside it, so the start is bounded instead and
    // the process ends; the platform starts it again with its back-off.
    let (opened, open) = std::sync::mpsc::channel();
    let (path, token, sessions) = (config.module.clone(), config.token.clone(), config.sessions);
    std::thread::spawn(move || {
        let result = (|| {
            let module = Module::load(&path)?;
            let hsm_info = module.describe()?;
            let pool = module.pool(&token, &user_pin, sessions)?;
            // The module stays loaded to the end of the process: unloading it at exit gains
            // nothing, and SoftHSM2 crashes in its exit handlers once it was unloaded after a
            // logout. The sessions close when the pool goes; nothing is finalised before the
            // process ends.
            std::mem::forget(module);
            Ok::<_, ti_hsm_sidecar::Error>((pool, hsm_info))
        })();
        let _ = opened.send(result);
    });
    let (pool, hsm_info) = match open.recv_timeout(config.common.start_timeout) {
        Ok(Ok(opened)) => opened,
        Ok(Err(ti_hsm_sidecar::Error::NoToken(label))) => {
            return Err(format!(
                "no token labelled {label}: the HSM is not reachable through the module, or has \
                 no such token"
            ));
        }
        Ok(Err(e)) => {
            return Err(format!(
                "the HSM behind {} for token {}: {e}",
                config.module.display(),
                config.token
            ));
        }
        Err(_) => {
            return Err(format!(
                "the HSM did not answer within {} ms (HSM_SIDECAR_START_TIMEOUT_MS): {} waits on \
                 it for token {}",
                sidecar::millis(config.common.start_timeout),
                config.module.display(),
                config.token
            ));
        }
    };
    let backend = Pkcs11Backend::new(pool, config.wait, config.iv, hsm_info.clone());
    let proxy = Arc::new(
        HsmProxy::start_with(backend, config.common.keys.clone()).map_err(|e| e.to_string())?,
    );
    sidecar::serve(
        NAME,
        proxy,
        &config.common,
        vec![
            ("module", config.module.display().to_string().into()),
            ("module_sha256", pinned.into()),
            ("module_info", hsm_info.into()),
            ("token", (&config.token).into()),
            ("sessions", config.sessions.get().into()),
        ],
    )
}
