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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] => serve(),
        ["health", "ready"] => health(Probe::Ready),
        ["health", "live"] => health(Probe::Live),
        _ => {
            eprintln!(
                "usage: ti-hsm-pkcs11-sidecar                serve, configured by HSM_SIDECAR_* variables\n\
                 \x20      ti-hsm-pkcs11-sidecar health ready   exit 0 if /v1/health says SERVING (startup, readiness)\n\
                 \x20      ti-hsm-pkcs11-sidecar health live    exit 0 if the sidecar answers at all (liveness)"
            );
            ExitCode::from(2)
        }
    }
}

/// A secret file's bytes after the start check of servers.md rule 27: refused when group or
/// others can write it, a warning when others can read it.
fn read_secret(path: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::PermissionsExt as _;
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    let mode = std::fs::metadata(path).map_err(fail)?.permissions().mode();
    if let Some(mode) = config::secret_mode(path, mode)? {
        log::warn(
            "others can read a secret file (servers.md rule 27)",
            &[
                ("file", path.display().to_string().into()),
                ("mode", mode.into()),
            ],
        );
    }
    std::fs::read(path).map_err(fail)
}

/// The user PIN of `path`, without the line end an editor or `echo` leaves.
fn user_pin(path: &std::path::Path) -> Result<cryptoki::types::AuthPin, String> {
    let pin =
        String::from_utf8(read_secret(path).map_err(|e| format!("HSM_SIDECAR_USER_PIN_PATH {e}"))?)
            .map_err(|_| "HSM_SIDECAR_USER_PIN_PATH: the PIN is not UTF-8".to_owned())?;
    Ok(cryptoki::types::AuthPin::from(
        pin.trim_end_matches(['\n', '\r']),
    ))
}

fn serve() -> ExitCode {
    let config = match Config::from_vars(
        |name| std::env::var(name).ok(),
        |path| std::fs::read_to_string(path),
    ) {
        Ok(config) => config,
        Err(e) => {
            log::error(
                "the configuration is refused",
                &[("error", e.to_string().into())],
            );
            return ExitCode::FAILURE;
        }
    };
    match run(&config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error("ti-hsm-pkcs11-sidecar stopped", &[("error", e.into())]);
            ExitCode::FAILURE
        }
    }
}

/// What an exec probe asks the sidecar's own listener for: a kubelet's HTTP probe does not
/// reach a Unix socket, and Docker's health check runs a command.
#[derive(Clone, Copy)]
enum Probe {
    /// `/v1/health` says SERVING: the token answers. Startup and readiness.
    Ready,
    /// The listener answers, SERVING or not. Liveness: a restart does not bring back an HSM,
    /// so the token's state does not restart the sidecar.
    Live,
}

/// Where the probe finds the sidecar of `listen`: its socket, or its TCP listener on
/// loopback, over TLS accepting the certificate the sidecar serves.
#[cfg(feature = "http")]
fn target(listen: &config::Listen) -> Result<ti_hsm_sidecar::transport::http::Target, String> {
    use std::sync::Arc;
    use ti_hsm_sidecar::transport::http::{Target, reachable};
    Ok(match listen {
        config::Listen::Unix(socket) => Target::Unix(socket.clone()),
        config::Listen::Plaintext { address } => Target::Plaintext(reachable(*address)),
        config::Listen::Tls { address, cert, .. } => {
            let chain = std::fs::read(cert).map_err(|e| format!("{}: {e}", cert.display()))?;
            let tls = ti_hsm_sidecar::transport::tls::pinned_client(&chain)
                .map_err(|e| format!("HSM_SIDECAR_LISTEN_TLS_CERT_PATH: {e}"))?;
            Target::Tls(reachable(*address), Arc::new(tls))
        }
    })
}

#[cfg(feature = "http")]
fn health(probe: Probe) -> ExitCode {
    const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
    let target = match config::listen(|name| std::env::var(name).ok())
        .map_err(|e| e.to_string())
        .and_then(|listen| target(&listen))
    {
        Ok(target) => target,
        Err(e) => {
            eprintln!("ti-hsm-pkcs11-sidecar health: {e}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("ti-hsm-pkcs11-sidecar health: {e}");
            return ExitCode::FAILURE;
        }
    };
    let answer = runtime.block_on(async {
        tokio::time::timeout(TIMEOUT, ti_hsm_sidecar::transport::http::probe(&target)).await
    });
    match (answer, probe) {
        (Ok(Ok(true)), _) | (Ok(Ok(false)), Probe::Live) => ExitCode::SUCCESS,
        (Ok(Ok(false)), Probe::Ready) => {
            eprintln!("ti-hsm-pkcs11-sidecar health: NOT_SERVING, the token does not answer");
            ExitCode::FAILURE
        }
        (Ok(Err(e)), _) => {
            eprintln!("ti-hsm-pkcs11-sidecar health: {e}");
            ExitCode::FAILURE
        }
        (Err(_), _) => {
            eprintln!("ti-hsm-pkcs11-sidecar health: no answer within {TIMEOUT:?}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "http")]
fn run(config: &Config) -> Result<(), String> {
    use std::sync::Arc;

    use sha2::Digest as _;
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
            ("timeout_ms", millis(config.start_timeout).into()),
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
    let (pool, hsm_info) = match open.recv_timeout(config.start_timeout) {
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
                millis(config.start_timeout),
                config.module.display(),
                config.token
            ));
        }
    };
    let backend = Pkcs11Backend::new(pool, config.wait, config.iv, hsm_info.clone());
    let proxy =
        Arc::new(HsmProxy::start_with(backend, config.keys.clone()).map_err(|e| e.to_string())?);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let (listener, mode) = listener(&config.listen)?;
    log::info(
        "ti-hsm-pkcs11-sidecar started",
        &[
            ("version", env!("CARGO_PKG_VERSION").into()),
            ("module", config.module.display().to_string().into()),
            ("module_sha256", pinned.into()),
            ("module_info", hsm_info.into()),
            ("token", (&config.token).into()),
            ("sessions", config.sessions.get().into()),
            ("listener", mode.into()),
        ],
    );
    keys_in_force(&config.keys);
    runtime.spawn(watch_keys(Arc::clone(&proxy), config.clone_keys_source()));
    let served = runtime.block_on(ti_hsm_sidecar::transport::http::serve(
        proxy,
        listener,
        config.health_interval,
        |change: &ti_hsm_sidecar::Change| {
            let (level, attrs) = health_changed(change);
            log::log(level, "health changed", &attrs);
        },
        shutdown(),
    ));
    // Dropping the runtime would wait for its blocking threads, and one blocked in the module
    // never returns (TASK-492).
    runtime.shutdown_background();
    served.map_err(|e| e.to_string())
}

#[cfg(feature = "http")]
fn millis(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Reports the keys in force (servers.md rule 7): the SHA-256 of the keys file, which an
/// operator compares across instances to see that every one has switched, and each `key_id`
/// with the label behind it and its role.
#[cfg(feature = "http")]
fn keys_in_force(keys: &ti_hsm_sidecar::KeySet) {
    let served = keys
        .iter()
        .map(|(key_id, served)| match served.role {
            Some(role) => format!("{key_id}={} ({})", served.label, role.as_str()),
            None => format!("{key_id}={}", served.label),
        })
        .collect::<Vec<_>>()
        .join(", ");
    log::info(
        "keys in force",
        &[
            ("keys_sha256", keys.digest().into()),
            ("keys", keys.len().into()),
            ("served", served.into()),
        ],
    );
}

/// Reads the keys file again every `interval`, outside the request path, and puts a changed
/// one in force as a whole once every key of it is found and checked in the store (servers.md
/// rule 8, a key set under rotation). A file that does not parse, restricts keys the listener
/// cannot hold, or names a key the store does not have fit leaves the set in force, and is
/// reported once, with how many changes were refused so far.
#[cfg(feature = "http")]
async fn watch_keys(proxy: std::sync::Arc<ti_hsm_sidecar::HsmProxy>, source: config::KeysSource) {
    let mut seen = proxy.in_force().digest().to_owned();
    let mut refused: u64 = 0;
    let mut ticks = tokio::time::interval(source.interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticks.tick().await;
    loop {
        ticks.tick().await;
        let file = source.path.clone();
        let read = tokio::task::spawn_blocking(move || std::fs::read_to_string(file))
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e)));
        // An unreadable file is reported once per kind of failure, as a changed one is once.
        let digest = match &read {
            Ok(json) => ti_hsm_sidecar::keys_file_digest(json),
            Err(e) => format!("unread: {}", e.kind()),
        };
        if digest == seen {
            continue;
        }
        seen.clone_from(&digest);
        match take(&proxy, &source.listen, read).await {
            Ok(keys) => keys_in_force(&keys),
            Err(reason) => {
                refused += 1;
                log::error(
                    "keys file not taken; the keys in force stay",
                    &[
                        ("path", source.path.display().to_string().into()),
                        ("keys_sha256", digest.into()),
                        ("in_force_sha256", proxy.in_force().digest().into()),
                        ("reason", reason.into()),
                        ("refused", refused.into()),
                    ],
                );
            }
        }
    }
}

/// Puts the keys file `read` in force, if it parses, its restrictions hold on `listen`, and
/// every key of it is found and fit in the store; the set put in force.
#[cfg(feature = "http")]
async fn take(
    proxy: &std::sync::Arc<ti_hsm_sidecar::HsmProxy>,
    listen: &config::Listen,
    read: std::io::Result<String>,
) -> Result<ti_hsm_sidecar::KeySet, String> {
    let json = read.map_err(|e| format!("not read: {e}"))?;
    let keys = ti_hsm_sidecar::KeySet::parse(&json).map_err(|e| e.to_string())?;
    config::callers_hold(listen, keys.callers()).map_err(|e| format!("it {e}"))?;
    let proxy = std::sync::Arc::clone(proxy);
    let in_force = keys.clone();
    tokio::task::spawn_blocking(move || proxy.replace(keys))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    Ok(in_force)
}

/// The listener of `listen`, with its TLS material read and checked (rules 17 and 29), and
/// the line that reports its mode.
#[cfg(feature = "http")]
fn listener(
    listen: &config::Listen,
) -> Result<(ti_hsm_sidecar::transport::Listener, String), String> {
    use ti_hsm_sidecar::transport::Listener;
    use ti_hsm_sidecar::transport::tls::{Clients, TlsListener};

    let read = |path: &std::path::Path| {
        std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
    };
    Ok(match listen {
        config::Listen::Unix(socket) => (
            Listener::Unix(socket.clone()),
            format!("on unix://{}", socket.display()),
        ),
        config::Listen::Tls {
            address,
            cert,
            key,
            clients,
        } => {
            let ca = clients.as_ref().map(|(ca, _)| read(ca)).transpose()?;
            let tls = TlsListener::new(
                &read(cert)?,
                &read_secret(key).map_err(|e| format!("HSM_SIDECAR_LISTEN_TLS_KEY_PATH {e}"))?,
                clients
                    .as_ref()
                    .zip(ca.as_deref())
                    .map(|((_, allow), ca)| Clients {
                        ca,
                        allow: allow.clone(),
                    }),
                std::time::SystemTime::now(),
            )
            .map_err(|e| format!("HSM_SIDECAR_LISTEN_TLS_*: {e}"))?;
            let mode = match clients {
                Some((_, allow)) => {
                    format!("on https://{address}, mTLS admitting {}", allow.join(", "))
                }
                None => format!("on https://{address}, TLS without client certificates"),
            };
            (
                Listener::Tls {
                    address: *address,
                    tls,
                },
                mode,
            )
        }
        config::Listen::Plaintext { address } => (
            Listener::Plaintext { address: *address },
            format!(
                "on http://{address} in plaintext, accepted by the operator, the caller unchecked (servers.md rule 29)"
            ),
        ),
    })
}

/// A change of health as a log line's level and attributes (servers.md rules 14 and 31): the
/// old state, `STARTING` for the first, the new one and the reason, which is the backend's and
/// names the operation, the key and the PKCS#11 return code, never data, a PIN or key
/// material. Not serving is a warning: the workload cannot sign meanwhile.
#[cfg(feature = "http")]
fn health_changed(
    change: &ti_hsm_sidecar::Change,
) -> (log::Level, [(&'static str, log::Value); 3]) {
    let word = |serving: bool| if serving { "SERVING" } else { "NOT_SERVING" };
    let level = if change.to {
        log::Level::Info
    } else {
        log::Level::Warn
    };
    (
        level,
        [
            ("from", change.from.map_or("STARTING", word).into()),
            ("to", word(change.to).into()),
            ("reason", (&change.reason).into()),
        ],
    )
}

#[cfg(feature = "http")]
async fn shutdown() {
    use tokio::signal::unix::{SignalKind, signal};
    match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        (Ok(mut term), Ok(mut int)) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
        }
        // Without signal handlers the sidecar runs until it is killed.
        _ => std::future::pending().await,
    }
}

#[cfg(all(test, feature = "http"))]
mod tests {
    use ti_hsm_sidecar::Change;
    use ti_hsm_sidecar::log;

    use super::health_changed;

    fn line(change: &Change) -> serde_json::Value {
        let (level, attrs) = health_changed(change);
        let line = log::line(jiff::Timestamp::UNIX_EPOCH, level, "health changed", &attrs);
        assert!(!line.contains('\n'), "{line}");
        serde_json::from_str(&line).unwrap()
    }

    /// servers.md rules 14 and 31, TASK-405 #1: a change of health is one JSON line with the
    /// old state, the new state and the reason; the first state comes from STARTING, and not
    /// serving is a warning.
    #[test]
    fn task_405_1_a_change_of_health_is_one_json_line() {
        let lost = line(&Change {
            from: Some(true),
            to: false,
            reason: "read the session's state: PKCS#11 DeviceError \"quoted\"\n".to_owned(),
        });
        assert_eq!(lost["level"], "WARN");
        assert_eq!(lost["msg"], "health changed");
        assert_eq!(lost["from"], "SERVING");
        assert_eq!(lost["to"], "NOT_SERVING");
        assert_eq!(
            lost["reason"],
            "read the session's state: PKCS#11 DeviceError \"quoted\"\n"
        );
        let first = line(&Change {
            from: None,
            to: true,
            reason: "the token answers".to_owned(),
        });
        assert_eq!(first["level"], "INFO");
        assert_eq!(
            (&first["from"], &first["to"]),
            (&"STARTING".into(), &"SERVING".into())
        );
    }
}
