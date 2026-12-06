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

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ti_hsm_sidecar::Iv;
use ti_hsm_sidecar::sidecar::{Common, ConfigError};

const DEFAULT_SESSIONS: usize = 4;
const DEFAULT_WAIT: Duration = Duration::from_secs(2);

/// What ti-hsm-pkcs11-sidecar runs with.
#[derive(Debug, PartialEq, Eq)]
pub struct Config {
    /// What every sidecar runs with.
    pub common: Common,
    /// The PKCS#11 module (`HSM_SIDECAR_PKCS11_MODULE_PATH`).
    pub module: PathBuf,
    /// The module's SHA-256 (`HSM_SIDECAR_PKCS11_MODULE_SHA256`, hex), checked before it is
    /// loaded (servers.md rule 7).
    pub module_sha256: [u8; 32],
    /// The token's label (`HSM_SIDECAR_TOKEN_LABEL`).
    pub token: String,
    /// The file holding the user PIN (`HSM_SIDECAR_USER_PIN_PATH`).
    pub user_pin: PathBuf,
    /// Sessions on the token (`HSM_SIDECAR_SESSIONS`, default 4).
    pub sessions: NonZeroUsize,
    /// How long a call waits for a free session (`HSM_SIDECAR_SESSION_WAIT_MS`, default 2000).
    pub wait: Duration,
    /// Where an AES-GCM IV comes from (`HSM_SIDECAR_GCM_IV`: `random` from C_GenerateRandom,
    /// as SoftHSM2 and Utimaco need, or `token`, made by the token, as HSMs in FIPS mode do).
    pub iv: Iv,
}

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

impl Config {
    /// Reads the configuration through `var` (the environment, in the binary) and the keys
    /// file through `read`.
    pub fn from_vars(
        var: impl Fn(&str) -> Option<String>,
        read: impl Fn(&Path) -> std::io::Result<String>,
    ) -> Result<Config, ConfigError> {
        let required = |name: &str| var(name).ok_or_else(|| error(format!("{name} is not set")));
        let common = Common::from_vars(&var, read)?;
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
        Ok(Config {
            common,
            module: PathBuf::from(required("HSM_SIDECAR_PKCS11_MODULE_PATH")?),
            module_sha256,
            token: required("HSM_SIDECAR_TOKEN_LABEL")?,
            user_pin,
            sessions,
            wait,
            iv,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use ti_hsm_sidecar::secret_mode;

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
        assert!(!config.common.keys.callers().is_empty());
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
            config.common.listen,
            ti_hsm_sidecar::sidecar::Listen::Unix(PathBuf::from(
                "/run/ti-hsm-pkcs11-sidecar/proxy.sock"
            ))
        );
        assert_eq!(config.module_sha256[1], 0x11);
        assert_eq!(config.iv, Iv::FromToken);
        assert_eq!(config.sessions.get(), 4);
        assert_eq!(config.common.keys.len(), 2);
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
            config(VENDOR).unwrap().common.start_timeout,
            Duration::from_secs(10)
        );
        let set: Vec<_> = VENDOR
            .iter()
            .copied()
            .chain([("HSM_SIDECAR_START_TIMEOUT_MS", "2500")])
            .collect();
        assert_eq!(
            config(&set).unwrap().common.start_timeout,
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
