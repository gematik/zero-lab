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

//! What every sidecar binary reads from its environment: where it listens, the keys file and
//! how often it is read again, the health interval and the bound of the start. A binary adds
//! what its backend needs.

use std::net::{SocketAddr, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::{Callers, KeySet};

const DEFAULT_HEALTH_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_START_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_KEYS_INTERVAL: Duration = Duration::from_secs(10);

/// What is wrong with the configuration; it names the variable or file, never a secret.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(pub String);

/// A [`ConfigError`] saying `message`.
pub fn error(message: impl Into<String>) -> ConfigError {
    ConfigError(message.into())
}

/// The milliseconds of `name`, from 1, or `default` where it is not set.
///
/// # Errors
///
/// [`ConfigError`] for a value that is not a number of milliseconds from 1.
pub fn millis_from_1(
    var: impl Fn(&str) -> Option<String>,
    name: &str,
    default: Duration,
) -> Result<Duration, ConfigError> {
    match var(name) {
        None => Ok(default),
        Some(ms) => match ms.parse() {
            Ok(0) | Err(_) => Err(error(format!("{name}: milliseconds from 1"))),
            Ok(ms) => Ok(Duration::from_millis(ms)),
        },
    }
}

/// What every sidecar runs with, whatever its backend.
#[derive(Debug, PartialEq, Eq)]
pub struct Common {
    /// Where it listens (`HSM_SIDECAR_LISTEN_URL`, [`Listen`]).
    pub listen: Listen,
    /// The keys to serve, with the callers each restricted key is for (A_28830): only an mTLS
    /// listener can hold a call to them, and the sidecar does not start otherwise.
    pub keys: KeySet,
    /// The keys file (`HSM_SIDECAR_KEYS_PATH`, JSON), read again while serving: a key set under
    /// rotation is refreshed at run time (servers.md rule 8).
    pub keys_path: PathBuf,
    /// How often the keys file is read again (`HSM_SIDECAR_KEYS_INTERVAL_MS`, default 10000).
    pub keys_interval: Duration,
    /// How often the background check asks the backend (`HSM_SIDECAR_HEALTH_INTERVAL_MS`,
    /// default 5000).
    pub health_interval: Duration,
    /// How long the start waits for the backend before the process ends
    /// (`HSM_SIDECAR_START_TIMEOUT_MS`, default 10000). It stays below what the startup probe
    /// allows, so a backend that does not answer ends the process with a message rather than
    /// a kill.
    pub start_timeout: Duration,
}

impl Common {
    /// Reads the variables every sidecar takes through `var` and the keys file through `read`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the variable or file that is wrong.
    pub fn from_vars(
        var: impl Fn(&str) -> Option<String>,
        read: impl Fn(&Path) -> std::io::Result<String>,
    ) -> Result<Common, ConfigError> {
        let listen = listen(&var)?;
        let keys_path = PathBuf::from(
            var("HSM_SIDECAR_KEYS_PATH")
                .ok_or_else(|| error("HSM_SIDECAR_KEYS_PATH is not set"))?,
        );
        let keys = read(&keys_path).map_err(|e| {
            error(format!(
                "HSM_SIDECAR_KEYS_PATH {}: {e}",
                keys_path.display()
            ))
        })?;
        let keys =
            KeySet::parse(&keys).map_err(|e| error(format!("HSM_SIDECAR_KEYS_PATH: {e}")))?;
        callers_hold(&listen, keys.callers())
            .map_err(|e| error(format!("HSM_SIDECAR_KEYS_PATH {e}")))?;
        Ok(Common {
            keys,
            keys_path,
            keys_interval: millis_from_1(
                &var,
                "HSM_SIDECAR_KEYS_INTERVAL_MS",
                DEFAULT_KEYS_INTERVAL,
            )?,
            health_interval: millis_from_1(
                &var,
                "HSM_SIDECAR_HEALTH_INTERVAL_MS",
                DEFAULT_HEALTH_INTERVAL,
            )?,
            start_timeout: millis_from_1(
                &var,
                "HSM_SIDECAR_START_TIMEOUT_MS",
                DEFAULT_START_TIMEOUT,
            )?,
            listen,
        })
    }

    /// What reading the keys file again needs.
    #[must_use]
    pub fn keys_source(&self) -> KeysSource {
        KeysSource {
            path: self.keys_path.clone(),
            interval: self.keys_interval,
            listen: self.listen.clone(),
        }
    }
}

/// Where the keys file is read again from, how often, and the listener its restrictions must
/// hold on.
#[derive(Clone, Debug)]
pub struct KeysSource {
    /// The keys file.
    pub path: PathBuf,
    /// How often it is read again.
    pub interval: Duration,
    /// The listener.
    pub listen: Listen,
}

/// Where the sidecar listens (`HSM_SIDECAR_LISTEN_URL`, servers.md rule 29): the URL's scheme
/// is the mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Listen {
    /// `unix:///path`: inside the pod.
    Unix(PathBuf),
    /// `https://host:port`: inside the cluster, the sidecar's own TLS from
    /// `HSM_SIDECAR_LISTEN_TLS_CERT_PATH` and `_KEY_PATH`; with `_CA_PATH` mTLS, admitting the
    /// identities of `_PEER_NAME`, a comma-separated list of DNS names or URIs.
    Tls {
        /// The address.
        address: SocketAddr,
        /// The certificate chain, PEM.
        cert: PathBuf,
        /// The private key, PEM.
        key: PathBuf,
        /// For mTLS: the client CA bundle and the identities admitted.
        clients: Option<(PathBuf, Vec<String>)>,
    },
    /// `http://host:port`: in plaintext, which the operator has accepted with
    /// `HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED=true` (servers.md rule 29), loopback included:
    /// a caller inside the pod takes the Unix socket.
    Plaintext {
        /// The address.
        address: SocketAddr,
    },
}

fn address(authority: &str) -> Result<SocketAddr, ConfigError> {
    let invalid = || error("HSM_SIDECAR_LISTEN_URL: a scheme, host and port, and no path");
    if authority.is_empty() || authority.contains('/') {
        return Err(invalid());
    }
    authority
        .to_socket_addrs()
        .map_err(|_| invalid())?
        .next()
        .ok_or_else(invalid)
}

/// Reads `HSM_SIDECAR_LISTEN_URL` and what its mode needs, and refuses what rule 17 refuses:
/// TLS settings beside plaintext, plaintext the operator has not accepted, an acceptance
/// beside TLS or a Unix socket, a client CA without identities, identities without a client
/// CA.
///
/// # Errors
///
/// [`ConfigError`] naming what is refused.
pub fn listen(var: impl Fn(&str) -> Option<String>) -> Result<Listen, ConfigError> {
    let url =
        var("HSM_SIDECAR_LISTEN_URL").ok_or_else(|| error("HSM_SIDECAR_LISTEN_URL is not set"))?;
    let tls_set = ["CERT_PATH", "KEY_PATH", "CA_PATH", "PEER_NAME"]
        .iter()
        .any(|suffix| var(&format!("HSM_SIDECAR_LISTEN_TLS_{suffix}")).is_some());
    // Like a terms-of-service agreement: one exact value, so that neither an empty
    // variable nor a "false" or "no" reads as consent.
    let accepted = match var("HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED").as_deref() {
        None => None,
        Some("true") => Some(true),
        Some(_) => {
            return Err(error(
                "HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED: true, or not set",
            ));
        }
    };
    if let Some(path) = url.strip_prefix("unix://") {
        if !path.starts_with('/') {
            return Err(error("HSM_SIDECAR_LISTEN_URL: unix:///absolute/path"));
        }
        if tls_set || accepted.is_some() {
            return Err(error(
                "HSM_SIDECAR_LISTEN_TLS_* and HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED are for a TCP listener, not a Unix socket",
            ));
        }
        return Ok(Listen::Unix(PathBuf::from(path)));
    }
    if let Some(authority) = url.strip_prefix("https://") {
        if accepted.is_some() {
            return Err(error(
                "HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED is for http://; https:// is the sidecar's own TLS",
            ));
        }
        let path = |suffix: &str| {
            let name = format!("HSM_SIDECAR_LISTEN_TLS_{suffix}");
            var(&name)
                .map(PathBuf::from)
                .ok_or_else(|| error(format!("{name} is not set")))
        };
        let peers: Vec<String> = var("HSM_SIDECAR_LISTEN_TLS_PEER_NAME")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect();
        let clients = match (var("HSM_SIDECAR_LISTEN_TLS_CA_PATH"), peers.is_empty()) {
            (Some(ca), false) => Some((PathBuf::from(ca), peers)),
            (None, true) => None,
            (Some(_), true) => {
                return Err(error(
                    "HSM_SIDECAR_LISTEN_TLS_CA_PATH without HSM_SIDECAR_LISTEN_TLS_PEER_NAME: mTLS admits named identities only",
                ));
            }
            (None, false) => {
                return Err(error(
                    "HSM_SIDECAR_LISTEN_TLS_PEER_NAME without HSM_SIDECAR_LISTEN_TLS_CA_PATH",
                ));
            }
        };
        return Ok(Listen::Tls {
            address: address(authority)?,
            cert: path("CERT_PATH")?,
            key: path("KEY_PATH")?,
            clients,
        });
    }
    if let Some(authority) = url.strip_prefix("http://") {
        if tls_set {
            return Err(error("HSM_SIDECAR_LISTEN_TLS_* is for https://"));
        }
        let address = address(authority)?;
        if accepted.is_none() {
            return Err(error(
                "http:// is plaintext the sidecar neither encrypts nor checks the caller of; the operator accepts it with HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED=true; inside the pod the sidecar listens on a Unix socket (servers.md rule 29)",
            ));
        }
        return Ok(Listen::Plaintext { address });
    }
    Err(error(
        "HSM_SIDECAR_LISTEN_URL: unix://, https:// or http://",
    ))
}

/// Whether the keys file's restrictions of keys to callers can hold on `listen`
/// (gemSpec_ZETA A_28830): callers are authenticated by mTLS, so a restriction needs an mTLS
/// listener and names only callers it admits. Asked at start and of every keys file read again.
///
/// # Errors
///
/// What does not hold, to follow the keys file's name in a message.
pub fn callers_hold(listen: &Listen, callers: &Callers) -> Result<(), String> {
    if callers.is_empty() {
        return Ok(());
    }
    let Listen::Tls {
        clients: Some((_, admitted)),
        ..
    } = listen
    else {
        return Err("restricts keys to callers, which only an mTLS listener \
             (https:// with HSM_SIDECAR_LISTEN_TLS_CA_PATH) can tell apart"
            .to_owned());
    };
    match callers
        .identities()
        .find(|name| !admitted.iter().any(|a| a == name))
    {
        Some(name) => Err(format!(
            "names the caller {name}, which HSM_SIDECAR_LISTEN_TLS_PEER_NAME does not admit"
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    type Case<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a str);

    fn listen_of(vars: &[(&str, &str)]) -> Result<Listen, ConfigError> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        listen(|name| vars.get(name).cloned())
    }

    /// servers.md rule 29: the listener is a URL whose scheme is the mode: a Unix socket at
    /// an absolute path, https:// with the sidecar's own TLS, or http:// in plaintext the
    /// operator has accepted. Anything else is refused.
    #[test]
    fn servers_rule_29_the_listener_is_a_url_whose_scheme_is_the_mode() {
        for url in [
            "tcp://0.0.0.0:50051",
            "unix://relative.sock",
            "/run/hsm.sock",
            "https://0.0.0.0:50051/path",
            "https://0.0.0.0",
        ] {
            assert!(
                listen_of(&[("HSM_SIDECAR_LISTEN_URL", url)]).is_err(),
                "{url}"
            );
        }
        let mtls = listen_of(&[
            ("HSM_SIDECAR_LISTEN_URL", "https://127.0.0.1:50051"),
            ("HSM_SIDECAR_LISTEN_TLS_CERT_PATH", "/tls/cert.pem"),
            ("HSM_SIDECAR_LISTEN_TLS_KEY_PATH", "/tls/key.pem"),
            ("HSM_SIDECAR_LISTEN_TLS_CA_PATH", "/tls/ca.pem"),
            (
                "HSM_SIDECAR_LISTEN_TLS_PEER_NAME",
                "spiffe://zeta/pep, pdp.zeta.svc",
            ),
        ])
        .unwrap();
        let Listen::Tls {
            clients: Some((_, allow)),
            ..
        } = &mtls
        else {
            panic!("{mtls:?}");
        };
        assert_eq!(allow, &["spiffe://zeta/pep", "pdp.zeta.svc"]);
        let plaintext = listen_of(&[
            ("HSM_SIDECAR_LISTEN_URL", "http://0.0.0.0:50051"),
            ("HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED", "true"),
        ])
        .unwrap();
        assert!(
            matches!(plaintext, Listen::Plaintext { .. }),
            "{plaintext:?}"
        );
    }

    /// servers.md rules 17 and 29: inconsistent combinations do not start: plaintext the
    /// operator has not accepted, on loopback too, or accepted with anything but `true`, TLS
    /// settings beside plaintext or a Unix socket, an acceptance beside the sidecar's own TLS
    /// or a Unix socket, a client CA without identities and identities without a client CA.
    #[test]
    fn servers_rule_17_an_inconsistent_listener_does_not_start() {
        let tls = [
            ("HSM_SIDECAR_LISTEN_TLS_CERT_PATH", "/tls/cert.pem"),
            ("HSM_SIDECAR_LISTEN_TLS_KEY_PATH", "/tls/key.pem"),
        ];
        let cases: [Case<'_>; 11] = [
            (
                "http://127.0.0.1:1",
                vec![],
                "HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED=true",
            ),
            (
                "http://[::1]:1",
                vec![],
                "HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED=true",
            ),
            (
                "http://0.0.0.0:1",
                vec![],
                "HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED=true",
            ),
            (
                "http://0.0.0.0:1",
                vec![("HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED", "")],
                "true, or not set",
            ),
            (
                "http://0.0.0.0:1",
                vec![("HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED", "yes")],
                "true, or not set",
            ),
            (
                "http://0.0.0.0:1",
                vec![("HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED", "false")],
                "true, or not set",
            ),
            (
                "http://0.0.0.0:1",
                vec![("HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED", "true"), tls[0]],
                "for https",
            ),
            (
                "unix:///run/hsm.sock",
                vec![("HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED", "true")],
                "not a Unix socket",
            ),
            (
                "https://127.0.0.1:1",
                vec![
                    tls[0],
                    tls[1],
                    ("HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED", "true"),
                ],
                "own TLS",
            ),
            (
                "https://127.0.0.1:1",
                vec![
                    tls[0],
                    tls[1],
                    ("HSM_SIDECAR_LISTEN_TLS_CA_PATH", "/tls/ca.pem"),
                ],
                "named identities",
            ),
            (
                "https://127.0.0.1:1",
                vec![tls[0], tls[1], ("HSM_SIDECAR_LISTEN_TLS_PEER_NAME", "a")],
                "without HSM_SIDECAR_LISTEN_TLS_CA_PATH",
            ),
        ];
        for (url, mut vars, says) in cases {
            vars.push(("HSM_SIDECAR_LISTEN_URL", url));
            let refused = listen_of(&vars).unwrap_err();
            assert!(refused.0.contains(says), "{url}: {refused}");
        }
    }
}
