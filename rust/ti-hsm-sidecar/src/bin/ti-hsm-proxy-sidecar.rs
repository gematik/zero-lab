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

//! `ti-hsm-proxy-sidecar`: the sidecar's interface in its HTTP mapping, on keys an elder HSM
//! proxy holds, called over gRPC (TASK-512). Everything but the backend is the sidecar's own:
//! the listener, the keys file and its rotation, the health and the probes. Configured by the
//! `HSM_SIDECAR_*` variables of `ti-hsm-pkcs11-sidecar` that are not about PKCS#11, and by
//! `HSM_SIDECAR_UPSTREAM_*`.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ti_hsm_sidecar::sidecar::config::{error, millis_from_1};
use ti_hsm_sidecar::sidecar::{self, Common, ConfigError};
use ti_hsm_sidecar::{GrpcBackend, HsmProxy, Upstream};

const NAME: &str = "ti-hsm-proxy-sidecar";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

fn main() -> ExitCode {
    sidecar::main(NAME, || {
        let var = |name: &str| std::env::var(name).ok();
        let common = Common::from_vars(var, |path| std::fs::read_to_string(path))
            .map_err(|e| format!("the configuration is refused: {e}"))?;
        let target = target(var).map_err(|e| format!("the configuration is refused: {e}"))?;
        let upstream = upstream(&target)?;
        let timeout = millis_from_1(var, "HSM_SIDECAR_UPSTREAM_TIMEOUT_MS", DEFAULT_TIMEOUT)
            .map_err(|e| format!("the configuration is refused: {e}"))?;
        let backend = GrpcBackend::connect(&upstream, timeout, std::time::SystemTime::now())
            .map_err(|e| e.to_string())?;
        let info = ti_hsm_sidecar::KeyBackend::describe(&backend);
        let proxy = Arc::new(
            HsmProxy::start_with(backend, common.keys.clone()).map_err(|e| e.to_string())?,
        );
        sidecar::serve(
            NAME,
            proxy,
            &common,
            vec![
                ("upstream", target.url().into()),
                ("upstream_info", info.into()),
                ("timeout_ms", sidecar::millis(timeout).into()),
            ],
        )
    })
}

/// Where the elder HSM proxy is (`HSM_SIDECAR_UPSTREAM_URL`, servers.md rule 29), and the files
/// its mode needs.
#[derive(Debug, PartialEq, Eq)]
enum Target {
    /// `https://host:port`: verified against `HSM_SIDECAR_UPSTREAM_TLS_CA_PATH`; with
    /// `_CERT_PATH` and `_KEY_PATH`, mTLS.
    Tls {
        authority: String,
        ca: std::path::PathBuf,
        client: Option<(std::path::PathBuf, std::path::PathBuf)>,
    },
    /// `http://host:port`: plaintext the operator has accepted with
    /// `HSM_SIDECAR_UPSTREAM_PLAINTEXT_ACCEPTED=true`.
    Plaintext { authority: String },
}

impl Target {
    fn url(&self) -> String {
        match self {
            Target::Tls {
                authority,
                client: Some(_),
                ..
            } => format!("https://{authority} (mTLS)"),
            Target::Tls { authority, .. } => format!("https://{authority}"),
            Target::Plaintext { authority } => {
                format!("http://{authority} in plaintext, accepted by the operator")
            }
        }
    }
}

/// Reads `HSM_SIDECAR_UPSTREAM_URL` and what its mode needs, and refuses what rule 17 refuses,
/// as for the listener: TLS settings beside plaintext, plaintext not accepted, an acceptance
/// beside TLS, a client certificate without its key or a key without its certificate.
fn target(var: impl Fn(&str) -> Option<String>) -> Result<Target, ConfigError> {
    let url = var("HSM_SIDECAR_UPSTREAM_URL")
        .ok_or_else(|| error("HSM_SIDECAR_UPSTREAM_URL is not set"))?;
    let path = |suffix: &str| {
        var(&format!("HSM_SIDECAR_UPSTREAM_TLS_{suffix}")).map(std::path::PathBuf::from)
    };
    let (ca, cert, key) = (path("CA_PATH"), path("CERT_PATH"), path("KEY_PATH"));
    let tls_set = ca.is_some() || cert.is_some() || key.is_some();
    let accepted = match var("HSM_SIDECAR_UPSTREAM_PLAINTEXT_ACCEPTED").as_deref() {
        None => false,
        Some("true") => true,
        Some(_) => {
            return Err(error(
                "HSM_SIDECAR_UPSTREAM_PLAINTEXT_ACCEPTED: true, or not set",
            ));
        }
    };
    let authority = |rest: &str| {
        if rest.is_empty() || rest.contains('/') || !rest.contains(':') {
            Err(error(
                "HSM_SIDECAR_UPSTREAM_URL: a scheme, host and port, and no path",
            ))
        } else {
            Ok(rest.to_owned())
        }
    };
    if let Some(rest) = url.strip_prefix("https://") {
        if accepted {
            return Err(error(
                "HSM_SIDECAR_UPSTREAM_PLAINTEXT_ACCEPTED is for http://",
            ));
        }
        let ca = ca.ok_or_else(|| {
            error("HSM_SIDECAR_UPSTREAM_TLS_CA_PATH is not set: the HSM proxy's certificate is verified against it")
        })?;
        let client = match (cert, key) {
            (Some(cert), Some(key)) => Some((cert, key)),
            (None, None) => None,
            _ => {
                return Err(error(
                    "HSM_SIDECAR_UPSTREAM_TLS_CERT_PATH and _KEY_PATH: both for mTLS, or neither",
                ));
            }
        };
        return Ok(Target::Tls {
            authority: authority(rest)?,
            ca,
            client,
        });
    }
    if let Some(rest) = url.strip_prefix("http://") {
        if tls_set {
            return Err(error("HSM_SIDECAR_UPSTREAM_TLS_* is for https://"));
        }
        if !accepted {
            return Err(error(
                "http:// is plaintext to the HSM proxy; the operator accepts it with HSM_SIDECAR_UPSTREAM_PLAINTEXT_ACCEPTED=true (servers.md rule 29)",
            ));
        }
        return Ok(Target::Plaintext {
            authority: authority(rest)?,
        });
    }
    Err(error("HSM_SIDECAR_UPSTREAM_URL: https:// or http://"))
}

/// The upstream of `target`, its files read: the client key under rule 27's check.
fn upstream(target: &Target) -> Result<Upstream, String> {
    let read = |path: &std::path::Path| {
        std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
    };
    Ok(match target {
        Target::Plaintext { authority } => Upstream::Plaintext {
            authority: authority.clone(),
        },
        Target::Tls {
            authority,
            ca,
            client,
        } => Upstream::Tls {
            authority: authority.clone(),
            ca: read(ca)?,
            client: match client {
                None => None,
                Some((cert, key)) => Some((
                    read(cert)?,
                    sidecar::read_secret(key)
                        .map_err(|e| format!("HSM_SIDECAR_UPSTREAM_TLS_KEY_PATH {e}"))?,
                )),
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn target_of(vars: &[(&str, &str)]) -> Result<Target, ConfigError> {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        target(|name| vars.get(name).cloned())
    }

    /// servers.md rule 29, TASK-512 #1: the HSM proxy is reached over TLS verified against a
    /// CA bundle, over mTLS with the sidecar's certificate, or in plaintext the operator has
    /// accepted.
    #[test]
    fn task_512_1_the_upstream_is_tls_mtls_or_accepted_plaintext() {
        let tls = target_of(&[
            ("HSM_SIDECAR_UPSTREAM_URL", "https://hsm.zeta.svc:50051"),
            ("HSM_SIDECAR_UPSTREAM_TLS_CA_PATH", "/tls/ca.pem"),
        ])
        .unwrap();
        assert!(matches!(tls, Target::Tls { client: None, .. }), "{tls:?}");
        let mtls = target_of(&[
            ("HSM_SIDECAR_UPSTREAM_URL", "https://hsm.zeta.svc:50051"),
            ("HSM_SIDECAR_UPSTREAM_TLS_CA_PATH", "/tls/ca.pem"),
            ("HSM_SIDECAR_UPSTREAM_TLS_CERT_PATH", "/tls/cert.pem"),
            ("HSM_SIDECAR_UPSTREAM_TLS_KEY_PATH", "/tls/key.pem"),
        ])
        .unwrap();
        assert!(
            matches!(
                mtls,
                Target::Tls {
                    client: Some(_),
                    ..
                }
            ),
            "{mtls:?}"
        );
        assert_eq!(
            target_of(&[
                ("HSM_SIDECAR_UPSTREAM_URL", "http://hsm-sim:50051"),
                ("HSM_SIDECAR_UPSTREAM_PLAINTEXT_ACCEPTED", "true"),
            ])
            .unwrap(),
            Target::Plaintext {
                authority: "hsm-sim:50051".to_owned()
            }
        );
    }

    /// servers.md rule 17: an inconsistent upstream does not start.
    #[test]
    fn servers_rule_17_an_inconsistent_upstream_does_not_start() {
        for (vars, says) in [
            (vec![], "HSM_SIDECAR_UPSTREAM_URL is not set"),
            (
                vec![("HSM_SIDECAR_UPSTREAM_URL", "grpc://hsm:1")],
                "https:// or http://",
            ),
            (
                vec![("HSM_SIDECAR_UPSTREAM_URL", "http://hsm:1")],
                "PLAINTEXT_ACCEPTED=true",
            ),
            (
                vec![
                    ("HSM_SIDECAR_UPSTREAM_URL", "http://hsm:1"),
                    ("HSM_SIDECAR_UPSTREAM_PLAINTEXT_ACCEPTED", "yes"),
                ],
                "true, or not set",
            ),
            (
                vec![
                    ("HSM_SIDECAR_UPSTREAM_URL", "http://hsm:1"),
                    ("HSM_SIDECAR_UPSTREAM_PLAINTEXT_ACCEPTED", "true"),
                    ("HSM_SIDECAR_UPSTREAM_TLS_CA_PATH", "/ca.pem"),
                ],
                "for https",
            ),
            (
                vec![("HSM_SIDECAR_UPSTREAM_URL", "https://hsm:1")],
                "CA_PATH is not set",
            ),
            (
                vec![
                    ("HSM_SIDECAR_UPSTREAM_URL", "https://hsm:1"),
                    ("HSM_SIDECAR_UPSTREAM_TLS_CA_PATH", "/ca.pem"),
                    ("HSM_SIDECAR_UPSTREAM_PLAINTEXT_ACCEPTED", "true"),
                ],
                "is for http://",
            ),
            (
                vec![
                    ("HSM_SIDECAR_UPSTREAM_URL", "https://hsm:1"),
                    ("HSM_SIDECAR_UPSTREAM_TLS_CA_PATH", "/ca.pem"),
                    ("HSM_SIDECAR_UPSTREAM_TLS_CERT_PATH", "/cert.pem"),
                ],
                "both for mTLS",
            ),
            (
                vec![
                    ("HSM_SIDECAR_UPSTREAM_URL", "https://hsm/path:1"),
                    ("HSM_SIDECAR_UPSTREAM_TLS_CA_PATH", "/ca.pem"),
                ],
                "no path",
            ),
        ] {
            let refused = target_of(&vars).unwrap_err();
            assert!(refused.0.contains(says), "{vars:?}: {refused}");
        }
    }
}
