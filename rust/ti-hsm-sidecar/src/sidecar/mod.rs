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

//! The sidecar around a backend, whichever it is: the command line and its exec probes, the
//! listener with its TLS, the keys file read again while serving, the background check of the
//! health and its log lines, and the end on SIGTERM. A binary reads what its backend needs,
//! starts it, and hands the [`HsmProxy`] to [`serve`].

pub mod config;

use std::process::ExitCode;
use std::sync::Arc;

pub use config::{Common, ConfigError, KeysSource, Listen, callers_hold, listen};

use crate::HsmProxy;
use crate::log;

/// The command line of a sidecar binary called `name`: no argument serves, `health ready` and
/// `health live` ask the running one, as an exec probe does.
pub fn main(name: &str, serve: impl FnOnce() -> Result<(), String>) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [] => match serve() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                log::error(&format!("{name} stopped"), &[("error", e.into())]);
                ExitCode::FAILURE
            }
        },
        ["health", "ready"] => health(name, Probe::Ready),
        ["health", "live"] => health(name, Probe::Live),
        _ => {
            eprintln!(
                "usage: {name}                serve, configured by HSM_SIDECAR_* variables\n\
                 \x20      {name} health ready   exit 0 if /v1/health says SERVING (startup, readiness)\n\
                 \x20      {name} health live    exit 0 if the sidecar answers at all (liveness)"
            );
            ExitCode::from(2)
        }
    }
}

/// Serves `proxy` as `common` says until SIGTERM or SIGINT, and reports the start with the
/// backend's `started` attributes (servers.md rule 7) and the keys in force.
///
/// # Errors
///
/// The listener's TLS material refused, or the listener not opened.
pub fn serve(
    name: &str,
    proxy: Arc<HsmProxy>,
    common: &Common,
    started: Vec<(&'static str, log::Value)>,
) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let (listener, mode) = listener(&common.listen)?;
    let mut attrs = vec![("version", env!("CARGO_PKG_VERSION").into())];
    attrs.extend(started);
    attrs.push(("listener", mode.into()));
    log::info(&format!("{name} started"), &attrs);
    keys_in_force(&common.keys);
    runtime.spawn(watch_keys(Arc::clone(&proxy), common.keys_source()));
    let served = runtime.block_on(crate::transport::http::serve(
        proxy,
        listener,
        common.health_interval,
        |change: &crate::Change| {
            let (level, attrs) = health_changed(change);
            log::log(level, "health changed", &attrs);
        },
        shutdown(),
    ));
    // Dropping the runtime would wait for its blocking threads, and one blocked in a backend
    // never returns (TASK-492).
    runtime.shutdown_background();
    served.map_err(|e| e.to_string())
}

/// A secret file's bytes after the start check of servers.md rule 27: refused when group or
/// others can write it, a warning when others can read it.
///
/// # Errors
///
/// The file not read, or group or others can write it.
pub fn read_secret(path: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::PermissionsExt as _;
    let fail = |e: std::io::Error| format!("{}: {e}", path.display());
    let mode = std::fs::metadata(path).map_err(fail)?.permissions().mode();
    if let Some(mode) = crate::secret_mode(path, mode)? {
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

/// What an exec probe asks the sidecar's own listener for: a kubelet's HTTP probe does not
/// reach a Unix socket, and Docker's health check runs a command.
#[derive(Clone, Copy)]
enum Probe {
    /// `/v1/health` says SERVING: the backend answers. Startup and readiness.
    Ready,
    /// The listener answers, SERVING or not. Liveness: a restart does not bring back an HSM,
    /// so the backend's state does not restart the sidecar.
    Live,
}

/// Where the probe finds the sidecar of `listen`: its socket, or its TCP listener on
/// loopback, over TLS accepting the certificate the sidecar serves.
fn target(listen: &Listen) -> Result<crate::transport::http::Target, String> {
    use crate::transport::http::{Target, reachable};
    use std::sync::Arc;
    Ok(match listen {
        Listen::Unix(socket) => Target::Unix(socket.clone()),
        Listen::Plaintext { address } => Target::Plaintext(reachable(*address)),
        Listen::Tls { address, cert, .. } => {
            let chain = std::fs::read(cert).map_err(|e| format!("{}: {e}", cert.display()))?;
            let tls = crate::transport::tls::pinned_client(&chain)
                .map_err(|e| format!("HSM_SIDECAR_LISTEN_TLS_CERT_PATH: {e}"))?;
            Target::Tls(reachable(*address), Arc::new(tls))
        }
    })
}

fn health(name: &str, probe: Probe) -> ExitCode {
    const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
    let target = match config::listen(|var| std::env::var(var).ok())
        .map_err(|e| e.to_string())
        .and_then(|listen| target(&listen))
    {
        Ok(target) => target,
        Err(e) => {
            eprintln!("{name} health: {e}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("{name} health: {e}");
            return ExitCode::FAILURE;
        }
    };
    let answer = runtime.block_on(async {
        tokio::time::timeout(TIMEOUT, crate::transport::http::probe(&target)).await
    });
    match (answer, probe) {
        (Ok(Ok(true)), _) | (Ok(Ok(false)), Probe::Live) => ExitCode::SUCCESS,
        (Ok(Ok(false)), Probe::Ready) => {
            eprintln!("{name} health: NOT_SERVING, the backend does not answer");
            ExitCode::FAILURE
        }
        (Ok(Err(e)), _) => {
            eprintln!("{name} health: {e}");
            ExitCode::FAILURE
        }
        (Err(_), _) => {
            eprintln!("{name} health: no answer within {TIMEOUT:?}");
            ExitCode::FAILURE
        }
    }
}

/// `duration` in whole milliseconds, for a log line.
#[must_use]
pub fn millis(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Reports the keys in force (servers.md rule 7): the SHA-256 of the keys file, which an
/// operator compares across instances to see that every one has switched, and each `key_id`
/// with the label behind it and its role.
fn keys_in_force(keys: &crate::KeySet) {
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
async fn watch_keys(proxy: std::sync::Arc<crate::HsmProxy>, source: KeysSource) {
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
            Ok(json) => crate::keys_file_digest(json),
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
async fn take(
    proxy: &std::sync::Arc<crate::HsmProxy>,
    listen: &Listen,
    read: std::io::Result<String>,
) -> Result<crate::KeySet, String> {
    let json = read.map_err(|e| format!("not read: {e}"))?;
    let keys = crate::KeySet::parse(&json).map_err(|e| e.to_string())?;
    callers_hold(listen, keys.callers()).map_err(|e| format!("it {e}"))?;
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
fn listener(listen: &Listen) -> Result<(crate::transport::Listener, String), String> {
    use crate::transport::Listener;
    use crate::transport::tls::{Clients, TlsListener};

    let read = |path: &std::path::Path| {
        std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
    };
    Ok(match listen {
        Listen::Unix(socket) => (
            Listener::Unix(socket.clone()),
            format!("on unix://{}", socket.display()),
        ),
        Listen::Tls {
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
        Listen::Plaintext { address } => (
            Listener::Plaintext { address: *address },
            format!(
                "on http://{address} in plaintext, accepted by the operator, the caller unchecked (servers.md rule 29)"
            ),
        ),
    })
}

/// A change of health as a log line's level and attributes (servers.md rules 14 and 31): the
/// old state, `STARTING` for the first, the new one and the reason, which is the backend's and
/// names the operation, the key and the store's own code, never data, a PIN or key
/// material. Not serving is a warning: the workload cannot sign meanwhile.
fn health_changed(change: &crate::Change) -> (log::Level, [(&'static str, log::Value); 3]) {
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

#[cfg(test)]
mod tests {
    use crate::Change;
    use crate::log;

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
