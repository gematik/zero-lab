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

//! The sidecar's configuration, from its environment and the files it names: read here,
//! at the edge, and handed to the library typed.

use std::net::{SocketAddr, ToSocketAddrs as _};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use ti_hsm_sidecar::secret_mode;
use ti_hsm_sidecar::{Callers, Iv, KeySet};

const DEFAULT_SESSIONS: usize = 4;
const DEFAULT_WAIT: Duration = Duration::from_secs(2);
const DEFAULT_HEALTH_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_START_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_KEYS_INTERVAL: Duration = Duration::from_secs(10);

/// What the sidecar runs with.
#[derive(Debug, PartialEq, Eq)]
pub struct Config {
    /// Where it listens (`HSM_SIDECAR_LISTEN_URL`, [`Listen`]).
    pub listen: Listen,
    /// The PKCS#11 module (`HSM_SIDECAR_PKCS11_MODULE_PATH`).
    pub module: PathBuf,
    /// The module's SHA-256 (`HSM_SIDECAR_PKCS11_MODULE_SHA256`, hex), checked before it is
    /// loaded (servers.md rule 7).
    pub module_sha256: [u8; 32],
    /// The token's label (`HSM_SIDECAR_TOKEN_LABEL`).
    pub token: String,
    /// The file holding the user PIN (`HSM_SIDECAR_USER_PIN_PATH`).
    pub user_pin: PathBuf,
    /// The keys to serve, with the callers each restricted key is for (A_28830): only an mTLS
    /// listener can hold a call to them, and the sidecar does not start otherwise.
    pub keys: KeySet,
    /// The keys file (`HSM_SIDECAR_KEYS_PATH`, JSON), read again while serving: a key set under
    /// rotation is refreshed at run time (servers.md rule 8).
    pub keys_path: PathBuf,
    /// How often the keys file is read again (`HSM_SIDECAR_KEYS_INTERVAL_MS`, default 10000).
    pub keys_interval: Duration,
    /// Sessions on the token (`HSM_SIDECAR_SESSIONS`, default 4).
    pub sessions: NonZeroUsize,
    /// How long a call waits for a free session (`HSM_SIDECAR_SESSION_WAIT_MS`, default 2000).
    pub wait: Duration,
    /// How often the background check asks the token (`HSM_SIDECAR_HEALTH_INTERVAL_MS`, default
    /// 5000).
    pub health_interval: Duration,
    /// How long the start waits for the module to initialise, find the token and open its
    /// sessions before the process ends (`HSM_SIDECAR_START_TIMEOUT_MS`, default 10000). It stays
    /// below what the startup probe allows, so an HSM that does not answer ends the process
    /// with a message rather than a kill.
    pub start_timeout: Duration,
    /// Where an AES-GCM IV comes from (`HSM_SIDECAR_GCM_IV`: `random` from C_GenerateRandom,
    /// as SoftHSM2 and Utimaco need, or `token`, made by the token, as HSMs in FIPS mode do).
    pub iv: Iv,
}

/// What is wrong with the configuration; it names the variable or file, never a secret.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(String);

fn error(message: impl Into<String>) -> ConfigError {
    ConfigError(message.into())
}

fn parse_sha256(hex: &str) -> Result<[u8; 32], ConfigError> {
    let invalid = || error("HSM_SIDECAR_PKCS11_MODULE_SHA256: 64 hex digits");
    let hex = hex.trim();
    // from_str_radix takes a sign, so "+f" would pass for a pair: only hex digits are let in.
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut out = [0u8; 32];
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    for (byte, pair) in out.iter_mut().zip(pairs) {
        let pair = std::str::from_utf8(pair).map_err(|_| invalid())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
    }
    Ok(out)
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

impl Config {
    /// Reads the configuration through `var` (the environment, in the binary) and the keys
    /// file through `read`.
    pub fn from_vars(
        var: impl Fn(&str) -> Option<String>,
        read: impl Fn(&Path) -> std::io::Result<String>,
    ) -> Result<Config, ConfigError> {
        let required = |name: &str| var(name).ok_or_else(|| error(format!("{name} is not set")));
        let listen = listen(&var)?;
        let module_sha256 = parse_sha256(&var("HSM_SIDECAR_PKCS11_MODULE_SHA256").ok_or_else(
            || {
                error(
                    "HSM_SIDECAR_PKCS11_MODULE_SHA256 is not set: a module is loaded only by its hash",
                )
            },
        )?)?;
        let user_pin = PathBuf::from(required("HSM_SIDECAR_USER_PIN_PATH")?);
        let iv = match var("HSM_SIDECAR_GCM_IV").as_deref() {
            Some("random") => Iv::Random,
            Some("token") => Iv::FromToken,
            Some(_) => return Err(error("HSM_SIDECAR_GCM_IV: random or token")),
            None => {
                return Err(error(
                    "HSM_SIDECAR_GCM_IV is not set: random, or token for an HSM that makes the IV",
                ));
            }
        };
        let keys_path = PathBuf::from(required("HSM_SIDECAR_KEYS_PATH")?);
        let keys = read(&keys_path).map_err(|e| {
            error(format!(
                "HSM_SIDECAR_KEYS_PATH {}: {e}",
                keys_path.display()
            ))
        })?;
        let sessions = match var("HSM_SIDECAR_SESSIONS") {
            None => NonZeroUsize::new(DEFAULT_SESSIONS),
            Some(n) => n.parse().ok(),
        }
        .ok_or_else(|| error("HSM_SIDECAR_SESSIONS: a number from 1"))?;
        let wait = match var("HSM_SIDECAR_SESSION_WAIT_MS") {
            None => DEFAULT_WAIT,
            Some(ms) => Duration::from_millis(
                ms.parse()
                    .map_err(|_| error("HSM_SIDECAR_SESSION_WAIT_MS: milliseconds"))?,
            ),
        };
        let health_interval = match var("HSM_SIDECAR_HEALTH_INTERVAL_MS") {
            None => DEFAULT_HEALTH_INTERVAL,
            Some(ms) => match ms.parse() {
                Ok(0) | Err(_) => {
                    return Err(error("HSM_SIDECAR_HEALTH_INTERVAL_MS: milliseconds from 1"));
                }
                Ok(ms) => Duration::from_millis(ms),
            },
        };
        let start_timeout = match var("HSM_SIDECAR_START_TIMEOUT_MS") {
            None => DEFAULT_START_TIMEOUT,
            Some(ms) => match ms.parse() {
                Ok(0) | Err(_) => {
                    return Err(error("HSM_SIDECAR_START_TIMEOUT_MS: milliseconds from 1"));
                }
                Ok(ms) => Duration::from_millis(ms),
            },
        };
        let keys =
            KeySet::parse(&keys).map_err(|e| error(format!("HSM_SIDECAR_KEYS_PATH: {e}")))?;
        callers_hold(&listen, keys.callers())
            .map_err(|e| error(format!("HSM_SIDECAR_KEYS_PATH {e}")))?;
        let keys_interval = match var("HSM_SIDECAR_KEYS_INTERVAL_MS") {
            None => DEFAULT_KEYS_INTERVAL,
            Some(ms) => match ms.parse() {
                Ok(0) | Err(_) => {
                    return Err(error("HSM_SIDECAR_KEYS_INTERVAL_MS: milliseconds from 1"));
                }
                Ok(ms) => Duration::from_millis(ms),
            },
        };
        Ok(Config {
            listen,
            health_interval,
            start_timeout,
            module: PathBuf::from(required("HSM_SIDECAR_PKCS11_MODULE_PATH")?),
            module_sha256,
            token: required("HSM_SIDECAR_TOKEN_LABEL")?,
            user_pin,
            keys,
            keys_path,
            keys_interval,
            sessions,
            wait,
            iv,
        })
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

impl Config {
    /// What reading the keys file again needs.
    pub fn clone_keys_source(&self) -> KeysSource {
        KeysSource {
            path: self.keys_path.clone(),
            interval: self.keys_interval,
            listen: self.listen.clone(),
        }
    }
}

/// Whether the keys file's restrictions of keys to callers can hold on `listen`
/// (gemSpec_ZETA A_28830): callers are authenticated by mTLS, so a restriction needs an mTLS
/// listener and names only callers it admits. Asked at start and of every keys file read again.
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

    const KEYS: &str = r#"{"keys": [{"key_id": "pep-sig", "kind": "ecdsa-p256"}, {"key_id": "kek-v1", "kind": "aes-256-gcm"}]}"#;
    const SHA: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn config(vars: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Config::from_vars(|name| vars.get(name).cloned(), |_| Ok(KEYS.to_owned()))
    }

    /// A_28830, #2: a keys file that restricts keys to callers starts only on an mTLS
    /// listener, and names only callers that listener admits.
    #[test]
    fn a_28830_restricted_keys_need_a_listener_that_tells_callers_apart() {
        const RESTRICTED: &str = r#"{"keys": [
            {"key_id": "pep-sig", "kind": "ecdsa-p256", "callers": ["spiffe://zeta/pep"]},
            {"key_id": "kek-v1", "kind": "aes-256-gcm"}]}"#;
        let with = |listen: &[(&str, &str)]| {
            let mut vars: HashMap<String, String> = VENDOR
                .iter()
                .chain(listen)
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            vars.remove("HSM_SIDECAR_LISTEN_URL");
            for (k, v) in listen {
                vars.insert((*k).to_owned(), (*v).to_owned());
            }
            Config::from_vars(
                |name| vars.get(name).cloned(),
                |_| Ok(RESTRICTED.to_owned()),
            )
        };
        let tls = [
            ("HSM_SIDECAR_LISTEN_URL", "https://0.0.0.0:50051"),
            ("HSM_SIDECAR_LISTEN_TLS_CERT_PATH", "/tls/cert.pem"),
            ("HSM_SIDECAR_LISTEN_TLS_KEY_PATH", "/tls/key.pem"),
        ];
        let mtls = |peers| {
            let mut vars = tls.to_vec();
            vars.push(("HSM_SIDECAR_LISTEN_TLS_CA_PATH", "/tls/ca.pem"));
            vars.push(("HSM_SIDECAR_LISTEN_TLS_PEER_NAME", peers));
            vars
        };
        let config = with(&mtls("spiffe://zeta/pep, spiffe://zeta/pdp")).unwrap();
        assert!(!config.keys.callers().is_empty());
        for (listen, says) in [
            (
                vec![(
                    "HSM_SIDECAR_LISTEN_URL",
                    "unix:///run/ti-hsm-pkcs11-sidecar/proxy.sock",
                )],
                "mTLS",
            ),
            (tls.to_vec(), "mTLS"),
            (
                vec![
                    ("HSM_SIDECAR_LISTEN_URL", "http://0.0.0.0:50051"),
                    ("HSM_SIDECAR_LISTEN_PLAINTEXT_ACCEPTED", "true"),
                ],
                "mTLS",
            ),
            (mtls("spiffe://zeta/pdp"), "spiffe://zeta/pep"),
        ] {
            let refused = with(&listen).unwrap_err();
            assert!(refused.0.contains(says), "{listen:?}: {refused}");
        }
    }

    const VENDOR: &[(&str, &str)] = &[
        (
            "HSM_SIDECAR_LISTEN_URL",
            "unix:///run/ti-hsm-pkcs11-sidecar/proxy.sock",
        ),
        ("HSM_SIDECAR_PKCS11_MODULE_PATH", "/opt/vendor/libpkcs11.so"),
        ("HSM_SIDECAR_PKCS11_MODULE_SHA256", SHA),
        ("HSM_SIDECAR_TOKEN_LABEL", "zeta"),
        ("HSM_SIDECAR_USER_PIN_PATH", "/run/secrets/pin"),
        (
            "HSM_SIDECAR_KEYS_PATH",
            "/etc/ti-hsm-pkcs11-sidecar/keys.json",
        ),
        ("HSM_SIDECAR_GCM_IV", "token"),
    ];

    /// servers.md rule 7: a module is loaded only with its SHA-256 pinned, and the PIN
    /// comes from a file.
    #[test]
    fn servers_rule_7_a_vendor_module_needs_its_hash_a_pin_file_and_an_iv_source() {
        let config = config(VENDOR).unwrap();
        assert_eq!(
            config.listen,
            Listen::Unix(PathBuf::from("/run/ti-hsm-pkcs11-sidecar/proxy.sock"))
        );
        assert_eq!(config.module_sha256[1], 0x11);
        assert_eq!(config.iv, Iv::FromToken);
        assert_eq!(config.sessions.get(), 4);
        assert_eq!(config.keys.len(), 2);
        for missing in [
            "HSM_SIDECAR_PKCS11_MODULE_SHA256",
            "HSM_SIDECAR_USER_PIN_PATH",
            "HSM_SIDECAR_GCM_IV",
        ] {
            let vars: Vec<_> = VENDOR
                .iter()
                .copied()
                .filter(|(k, _)| *k != missing)
                .collect();
            let refused = super::tests::config(&vars).unwrap_err();
            assert!(refused.0.contains(missing), "{refused}");
        }
    }

    /// TASK-483: the start is bounded, by default well below the 60 s of the startup probe in
    /// the examples, and an unbounded or unreadable bound does not start.
    #[test]
    fn task_483_the_wait_for_the_hsm_at_start_is_bounded() {
        assert_eq!(
            config(VENDOR).unwrap().start_timeout,
            Duration::from_secs(10)
        );
        let set: Vec<_> = VENDOR
            .iter()
            .copied()
            .chain([("HSM_SIDECAR_START_TIMEOUT_MS", "2500")])
            .collect();
        assert_eq!(
            config(&set).unwrap().start_timeout,
            Duration::from_millis(2500)
        );
        for refused in ["0", "-1", "10s", ""] {
            let vars: Vec<_> = VENDOR
                .iter()
                .copied()
                .chain([("HSM_SIDECAR_START_TIMEOUT_MS", refused)])
                .collect();
            let error = config(&vars).unwrap_err();
            assert!(
                error.0.contains("HSM_SIDECAR_START_TIMEOUT_MS"),
                "{refused}: {error}"
            );
        }
    }

    /// servers.md rule 27: a secret file group or others can write is refused, naming file
    /// and mode; one others can read is a warning; owner and group reading is quiet.
    #[test]
    fn servers_rule_27_a_secret_file_others_can_write_is_refused_one_they_read_warned() {
        let path = Path::new("/run/secrets/pin");
        for mode in [0o100_620, 0o602, 0o666, 0o777] {
            let error = secret_mode(path, mode).unwrap_err();
            assert!(
                error.contains("/run/secrets/pin")
                    && error.contains(&format!("{:#05o}", mode & 0o777)),
                "{error}"
            );
        }
        for mode in [0o400, 0o440, 0o600, 0o100_640] {
            assert_eq!(secret_mode(path, mode), Ok(None), "{mode:o}");
        }
        assert_eq!(secret_mode(path, 0o644), Ok(Some("0o644".into())));
    }

    /// servers.md rule 17, TASK-477: ti-hsm-pkcs11-sidecar has no simulator mode, in any build. The
    /// switch of the old one unlocks nothing: a module without its hash, a PIN file and an
    /// IV source does not start.
    #[test]
    fn servers_rule_17_hsm_proxy_has_no_simulator_mode() {
        let refused = config(&[
            ("HSM_SIDECAR_SIMULATOR", "true"),
            ("HSM_SIDECAR_LISTEN_URL", "unix:///tmp/hsm.sock"),
            (
                "HSM_SIDECAR_PKCS11_MODULE_PATH",
                "/opt/softhsm/lib/libsofthsm2.so",
            ),
            ("HSM_SIDECAR_TOKEN_LABEL", "zeta"),
            ("HSM_SIDECAR_KEYS_PATH", "keys.json"),
        ])
        .unwrap_err();
        assert!(
            refused.0.contains("HSM_SIDECAR_PKCS11_MODULE_SHA256"),
            "{refused}"
        );
    }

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
            let mut vars = VENDOR.to_vec();
            vars[0] = ("HSM_SIDECAR_LISTEN_URL", url);
            assert!(config(&vars).is_err(), "{url}");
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

    #[test]
    fn a_module_hash_is_64_hex_digits() {
        assert!(parse_sha256(SHA).is_ok());
        for bad in [
            "",
            "00",
            &SHA[..63],
            &format!("{}g", &SHA[..63]),
            &format!("ä{}", &SHA[2..]),
            &"+f".repeat(32),
        ] {
            assert!(parse_sha256(bad).is_err(), "{bad}");
        }
    }
}
