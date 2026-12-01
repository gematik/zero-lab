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

//! The `.kon` file: how to reach a Konnektor and whom to act as, shared with the Go
//! and Kotlin clients.
//!
//! `${NAME}` is expanded from the environment in the raw text, before parsing, in any
//! position, as the `.kon` format v1.1.0 §4 (zeta-cli `docs/kon-format.md`) and the Go
//! client do. Stricter than §4:
//! - only `${NAME}` with `NAME` matching `[A-Za-z_][A-Za-z0-9_]*`: no `$NAME`, defaults,
//!   nesting or other shell syntax; a `$` not followed by `{` is literal;
//! - an unset variable is an error, not an empty string;
//! - a value may not change the JSON's structure: inside a string no `"`, `\` or control
//!   character, outside one only `true`, `false`, `null` or a number;
//! - expanded values are not scanned again.
//!
//! A `.kon` file is therefore trusted like a script: one from someone else can send any
//! environment variable to the host in its `url`.

use core::fmt;

use serde::Deserialize;
use serde_json::Value;
use ti_types::Env;

use crate::error::Error;

/// A parsed and validated `.kon` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dotkon {
    /// Format version, informational.
    pub version: Option<String>,
    /// Base URL of the Konnektor; the service directory is `connector.sds` below it.
    pub url: String,
    /// Replace scheme and host of every endpoint in the service directory with those of
    /// `url`, for Konnektors behind NAT or a port forward.
    pub rewrite_service_endpoints: bool,
    /// Call context: Mandant.
    pub mandant_id: String,
    /// Call context: workplace.
    pub workplace_id: String,
    /// Call context: client system.
    pub client_system_id: String,
    /// Call context: user, needed by some operations (e.g. with an HBA).
    pub user_id: Option<String>,
    /// How the client authenticates.
    pub credentials: Credentials,
    /// The TI environment the Konnektor is connected to, if stated.
    pub env: Option<Env>,
    /// Skip TLS server verification. Only for test Konnektors.
    pub insecure_skip_verify: bool,
    /// The name the Konnektor's TLS certificate must carry (and the SNI sent), when it
    /// differs from the host in `url`.
    pub expected_host: Option<String>,
    /// DER certificates to trust for the Konnektor's TLS: CA certificates as anchors,
    /// end-entity certificates as pins.
    pub trust_store: Vec<Vec<u8>>,
    /// Names of the environment variables that were expanded, sorted, for diagnostics;
    /// never their values.
    pub variables: Vec<String>,
}

/// Client authentication at the Konnektor.
#[derive(Clone, PartialEq, Eq)]
pub enum Credentials {
    /// HTTP basic authentication.
    Basic {
        /// User name.
        username: String,
        /// Password.
        password: String,
    },
    /// Mutual TLS with the certificate and key of a PKCS#12 file.
    Pkcs12 {
        /// The PKCS#12 bytes.
        data: Vec<u8>,
        /// Its password.
        password: String,
    },
    /// No client authentication: neither a client certificate nor an `Authorization`
    /// header. For Konnektors that do not authenticate client systems.
    None,
}

impl Credentials {
    /// The `credentials.type` of the `.kon` file: `basic`, `pkcs12` or `none`.
    pub fn kind(&self) -> &'static str {
        match self {
            Credentials::Basic { .. } => "basic",
            Credentials::Pkcs12 { .. } => "pkcs12",
            Credentials::None => "none",
        }
    }

    /// The client certificate (DER) and its private key that `pkcs12` credentials present
    /// in the TLS handshake: the file's first certificate that has its key. `None` for
    /// `basic` and `none`.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] when the file cannot be decoded or holds no such pair.
    pub fn client_identity(&self) -> Result<Option<(Vec<u8>, ti_pkcs12::KeyBag)>, Error> {
        let Credentials::Pkcs12 { data, password } = self else {
            return Ok(None);
        };
        let mut p12 = ti_pkcs12::decode(data, password)
            .map_err(|e| Error::Config(format!("credentials: {e}")))?;
        let pair = p12.pairs().into_iter().next().ok_or_else(|| {
            Error::Config("credentials: no certificate with its private key".into())
        })?;
        let key = p12.keys.swap_remove(pair.key);
        let certificate = p12.certificates.swap_remove(pair.certificate).der;
        Ok(Some((certificate, key)))
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Credentials::Basic { username, .. } => f
                .debug_struct("Basic")
                .field("username", username)
                .finish_non_exhaustive(),
            Credentials::Pkcs12 { data, .. } => f
                .debug_struct("Pkcs12")
                .field("bytes", &data.len())
                .finish_non_exhaustive(),
            Credentials::None => f.write_str("None"),
        }
    }
}

/// Everything wrong with a `.kon` file, collected rather than one at a time.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid .kon configuration:\n  - {}", .problems.join("\n  - "))]
pub struct DotkonError {
    /// One line per problem.
    pub problems: Vec<String>,
}

/// The file as written; every field optional so that validation can report all gaps.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Raw {
    version: Option<String>,
    url: Option<String>,
    #[serde(default)]
    rewrite_service_endpoints: bool,
    mandant_id: Option<String>,
    workplace_id: Option<String>,
    client_system_id: Option<String>,
    user_id: Option<String>,
    credentials: Option<RawCredentials>,
    env: Option<String>,
    #[serde(default)]
    insecure_skip_verify: bool,
    expected_host: Option<String>,
    #[serde(default)]
    trust_store: Vec<String>,
}

#[derive(Deserialize)]
struct RawCredentials {
    #[serde(rename = "type")]
    kind: Option<String>,
    username: Option<String>,
    password: Option<String>,
    data: Option<String>,
}

impl Dotkon {
    /// Parses a `.kon` file, expanding `${NAME}` from the process environment.
    ///
    /// # Errors
    ///
    /// [`DotkonError`] listing every problem found.
    pub fn parse(json: &[u8]) -> Result<Self, DotkonError> {
        Self::parse_with(json, |name| std::env::var(name).ok())
    }

    /// Parses a `.kon` file, expanding `${NAME}` through `lookup`.
    ///
    /// # Errors
    ///
    /// [`DotkonError`] listing every problem found.
    pub fn parse_with(
        json: &[u8],
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, DotkonError> {
        let (text, placeholders) = scan(json)?;
        let mut problems = Vec::new();
        let mut expanded = String::with_capacity(text.len());
        let mut done = 0;
        for p in &placeholders {
            expanded.push_str(&text[done..p.range.start]);
            done = p.range.end;
            let Some(value) = lookup(p.name) else {
                problems.push(format!(
                    "line {}: environment variable {} is not set",
                    p.line, p.name
                ));
                continue;
            };
            match keeps_structure(&value, p.in_string) {
                Ok(()) => expanded.push_str(&value),
                Err(why) => problems.push(format!(
                    "line {}: the value of {} {why}, which would change the JSON",
                    p.line, p.name
                )),
            }
        }
        expanded.push_str(&text[done..]);
        if !problems.is_empty() {
            return Err(DotkonError { problems });
        }
        parse_expanded(&expanded, variables(&placeholders), false)
    }

    /// Parses a `.kon` file without its environment: each `${NAME}` stays as it is, and a
    /// string holding one is not checked for its format. For judging a file before it is
    /// saved.
    pub(crate) fn parse_template(json: &[u8]) -> Result<Self, DotkonError> {
        let (text, placeholders) = scan(json)?;
        let mut kept = String::with_capacity(text.len());
        let mut done = 0;
        for p in placeholders.iter().filter(|p| !p.in_string) {
            kept.push_str(&text[done..p.range.start]);
            kept.push_str("false");
            done = p.range.end;
        }
        kept.push_str(&text[done..]);
        parse_expanded(&kept, variables(&placeholders), true)
    }

    /// The HTTP `Authorization` header value for basic credentials.
    pub fn authorization(&self) -> Option<String> {
        match &self.credentials {
            Credentials::Basic { username, password } => Some(format!(
                "Basic {}",
                crate::b64::encode(format!("{username}:{password}"))
            )),
            Credentials::Pkcs12 { .. } | Credentials::None => None,
        }
    }
}

fn parse_expanded(
    text: &str,
    variables: Vec<String>,
    templated: bool,
) -> Result<Dotkon, DotkonError> {
    let raw: Raw = serde_json::from_str(text).map_err(|e| DotkonError {
        problems: vec![format!("not a .kon file: {e}")],
    })?;
    let mut problems = Vec::new();
    let dotkon = validate(raw, &mut problems, variables, templated);
    match dotkon {
        Some(dotkon) if problems.is_empty() => Ok(dotkon),
        _ => Err(DotkonError { problems }),
    }
}

/// A `${NAME}` in the raw text.
struct Placeholder<'a> {
    range: core::ops::Range<usize>,
    name: &'a str,
    line: usize,
    in_string: bool,
}

/// The text of `json` and its placeholders, in order. A `$` not followed by `{` is
/// literal; a placeholder found is never scanned again after expansion.
fn scan(json: &[u8]) -> Result<(&str, Vec<Placeholder<'_>>), DotkonError> {
    let text = core::str::from_utf8(json).map_err(|e| DotkonError {
        problems: vec![format!("not UTF-8: {e}")],
    })?;
    let bytes = text.as_bytes();
    let mut placeholders = Vec::new();
    let mut problems = Vec::new();
    let (mut i, mut line, mut in_string) = (0, 1, false);
    while let Some(&b) = bytes.get(i) {
        match b {
            b'\n' => line += 1,
            b'\\' if in_string => i += 1,
            b'"' => in_string = !in_string,
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                let len = text[i + 2..]
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(text.len() - i - 2);
                let name = &text[i + 2..i + 2 + len];
                if bytes.get(i + 2 + len) != Some(&b'}') || !is_variable_name(name) {
                    problems.push(format!(
                        "line {line}: ${{ is not followed by a variable name \
                         ([A-Za-z_][A-Za-z0-9_]*) and }}"
                    ));
                    i += 2;
                    continue;
                }
                placeholders.push(Placeholder {
                    range: i..i + 2 + len + 1,
                    name,
                    line,
                    in_string,
                });
                i += 2 + len + 1;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    if problems.is_empty() {
        Ok((text, placeholders))
    } else {
        Err(DotkonError { problems })
    }
}

fn is_variable_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether `value` put in place of a placeholder leaves the JSON's tokens as they are:
/// inside a string it may not end the string or start an escape, outside one it must be
/// a single scalar.
fn keeps_structure(value: &str, in_string: bool) -> Result<(), &'static str> {
    if in_string {
        if value.contains(['"', '\\']) || value.chars().any(char::is_control) {
            return Err("contains \", \\, a line break or another control character");
        }
    } else if !matches!(
        serde_json::from_str::<Value>(value),
        Ok(Value::Bool(_) | Value::Null | Value::Number(_))
    ) || value.trim() != value
    {
        return Err("outside a string is not true, false, null or a number");
    }
    Ok(())
}

/// The names of `placeholders`, sorted and once each.
fn variables(placeholders: &[Placeholder<'_>]) -> Vec<String> {
    let mut names: Vec<String> = placeholders.iter().map(|p| p.name.to_owned()).collect();
    names.sort();
    names.dedup();
    names
}

/// Checks `raw`. With `templated`, a string still holding a `${NAME}` is only required,
/// not checked for its format.
fn validate(
    raw: Raw,
    problems: &mut Vec<String>,
    variables: Vec<String>,
    templated: bool,
) -> Option<Dotkon> {
    let unexpanded = |text: &str| templated && text.contains("${");
    let mut required = |value: Option<String>, name: &str| {
        let value = value.filter(|v| !v.is_empty());
        if value.is_none() {
            problems.push(format!("\"{name}\" is required"));
        }
        value.unwrap_or_default()
    };
    let url = required(raw.url, "url");
    let mandant_id = required(raw.mandant_id, "mandantId");
    let workplace_id = required(raw.workplace_id, "workplaceId");
    let client_system_id = required(raw.client_system_id, "clientSystemId");
    if !url.is_empty() && !unexpanded(&url) && crate::sds::split_origin(&url).is_none() {
        problems.push(format!(
            "\"url\" must be an http or https URL with a host (got {url:?})"
        ));
    }
    let env = raw
        .env
        .filter(|e| !e.is_empty() && !unexpanded(e))
        .and_then(|e| {
            let env = e.parse().ok();
            if env.is_none() {
                problems.push(format!("\"env\" must be one of ru, tu, pu (got {e:?})"));
            }
            env
        });
    let credentials = match raw.credentials {
        None => {
            problems.push("\"credentials\" is required".into());
            None
        }
        Some(c) => credentials(c, problems, unexpanded),
    };
    let mut trust_store = Vec::new();
    for (i, text) in raw.trust_store.iter().enumerate() {
        if unexpanded(text) {
            continue;
        }
        match decode_base64(text) {
            Some(der) if der.first() == Some(&0x30) => trust_store.push(der),
            _ => problems.push(format!(
                "\"trustStore[{i}]\" is not a base64 DER certificate"
            )),
        }
    }
    Some(Dotkon {
        version: raw.version,
        url,
        rewrite_service_endpoints: raw.rewrite_service_endpoints,
        mandant_id,
        workplace_id,
        client_system_id,
        user_id: raw.user_id.filter(|u| !u.is_empty()),
        credentials: credentials?,
        env,
        insecure_skip_verify: raw.insecure_skip_verify,
        expected_host: raw.expected_host.filter(|h| !h.is_empty()),
        trust_store,
        variables,
    })
}

fn credentials(
    raw: RawCredentials,
    problems: &mut Vec<String>,
    unexpanded: impl Fn(&str) -> bool,
) -> Option<Credentials> {
    let mut required = |value: Option<String>, name: &str, kind: &str| {
        let value = value.filter(|v| !v.is_empty());
        if value.is_none() {
            problems.push(format!(
                "\"credentials.{name}\" is required for {kind} credentials"
            ));
        }
        value
    };
    match raw.kind.as_deref() {
        Some("basic") => {
            let username = required(raw.username, "username", "basic");
            let password = required(raw.password, "password", "basic");
            Some(Credentials::Basic {
                username: username?,
                password: password?,
            })
        }
        Some("pkcs12") => {
            let data = required(raw.data, "data", "pkcs12")?;
            let data = if unexpanded(&data) {
                Some(Vec::new())
            } else {
                decode_base64(&data)
            };
            let Some(data) = data else {
                problems.push("\"credentials.data\" is not base64".into());
                return None;
            };
            Some(Credentials::Pkcs12 {
                data,
                password: raw.password.unwrap_or_default(),
            })
        }
        Some("none") => Some(Credentials::None),
        None | Some("") => {
            problems.push("\"credentials.type\" is required".into());
            None
        }
        Some(other) => {
            problems.push(format!(
                "unsupported \"credentials.type\": {other:?} (must be basic, pkcs12 or none)"
            ));
            None
        }
    }
}

/// Standard base64, ignoring line breaks and other whitespace (MIME-style wrapping).
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    crate::b64::decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &str) -> Option<String> {
        match name {
            "KON_PASSWORD" => Some("s3cr$et${OTHER}".into()),
            "KON_USER" => Some("user".into()),
            "OTHER" => Some("never".into()),
            "HOST" => Some("konnektor.example.com".into()),
            "PORT" => Some("8443".into()),
            "TI_ENV" => Some("tu".into()),
            "YES" => Some("true".into()),
            "QUOTE" => Some("x\", \"url\": \"https://evil.example".into()),
            "BACKSLASH" => Some("a\\u0022".into()),
            "NEWLINE" => Some("MIIB\nAAA=".into()),
            "OBJECT" => Some("{}".into()),
            "STRING" => Some("\"x\"".into()),
            "SPACED" => Some(" true".into()),
            _ => None,
        }
    }

    fn parse(json: &str) -> Result<Dotkon, DotkonError> {
        Dotkon::parse_with(json.as_bytes(), env)
    }

    const BASIC: &str = r#"{
        "version": "1.0.0",
        "url": "https://konnektor.example.com:8443",
        "mandantId": "M1", "workplaceId": "W1", "clientSystemId": "C1", "userId": "U1",
        "credentials": {"type": "basic", "username": "${KON_USER}", "password": "${KON_PASSWORD}"},
        "env": "ru", "insecureSkipVerify": true, "expectedHost": "konnektor.example.com"
    }"#;

    #[test]
    fn parses_like_go() {
        let kon = parse(BASIC).unwrap();
        assert_eq!(kon.url, "https://konnektor.example.com:8443");
        assert_eq!(
            (&*kon.mandant_id, &*kon.workplace_id, &*kon.client_system_id),
            ("M1", "W1", "C1")
        );
        assert_eq!(kon.user_id.as_deref(), Some("U1"));
        assert_eq!(kon.env, Some(Env::Ref));
        assert!(kon.insecure_skip_verify);
        assert_eq!(kon.expected_host.as_deref(), Some("konnektor.example.com"));
        assert_eq!(kon.variables, ["KON_PASSWORD", "KON_USER"]);
    }

    #[test]
    fn expanded_values_are_not_expanded_again() {
        let kon = parse(BASIC).unwrap();
        assert_eq!(
            kon.credentials,
            Credentials::Basic {
                username: "user".into(),
                password: "s3cr$et${OTHER}".into(),
            }
        );
        assert!(
            !format!("{kon:?}").contains("s3cr"),
            "Debug hides the password"
        );
    }

    #[test]
    fn variables_are_expanded_in_any_position() {
        let json = BASIC
            .replace(
                "https://konnektor.example.com:8443",
                "https://${HOST}:${PORT}",
            )
            .replace("\"ru\"", "\"${TI_ENV}\"")
            .replace(
                "\"insecureSkipVerify\": true",
                "\"insecureSkipVerify\": ${YES}",
            );
        let kon = parse(&json).unwrap();
        assert_eq!(kon.url, "https://konnektor.example.com:8443");
        assert_eq!(kon.env, Some(Env::Test));
        assert!(kon.insecure_skip_verify);
        assert_eq!(
            kon.variables,
            ["HOST", "KON_PASSWORD", "KON_USER", "PORT", "TI_ENV", "YES"]
        );
    }

    #[test]
    fn values_that_would_change_the_json_are_refused() {
        for name in ["QUOTE", "BACKSLASH", "NEWLINE"] {
            let err =
                parse(&BASIC.replace("${KON_PASSWORD}", &format!("${{{name}}}"))).unwrap_err();
            assert_eq!(
                err.problems,
                [format!(
                    "line 5: the value of {name} contains \", \\, a line break or another \
                     control character, which would change the JSON"
                )]
            );
        }
        for name in ["OBJECT", "STRING", "SPACED", "KON_USER"] {
            let json = BASIC.replace(
                "\"insecureSkipVerify\": true",
                &format!("\"insecureSkipVerify\": ${{{name}}}"),
            );
            let err = parse(&json).unwrap_err();
            assert!(
                err.problems[0].ends_with(
                    "outside a string is not true, false, null or a number, which would change the JSON"
                ),
                "{name}: {err}"
            );
        }
    }

    #[test]
    fn an_unset_variable_is_an_error() {
        let err = parse(
            &BASIC
                .replace("${KON_USER}", "${UNSET}")
                .replace("\"M1\"", "\"${ALSO_UNSET}\""),
        )
        .unwrap_err();
        assert_eq!(
            err.problems,
            [
                "line 4: environment variable ALSO_UNSET is not set",
                "line 5: environment variable UNSET is not set",
            ]
        );
    }

    #[test]
    fn only_plain_variable_names() {
        for password in [
            "${KON_PASSWORD:-x}",
            "${1ABC}",
            "${}",
            "${KON_${OTHER}}",
            "${KON_PASSWORD",
        ] {
            let err = parse(&BASIC.replace("${KON_PASSWORD}", password)).unwrap_err();
            assert_eq!(
                err.problems[0],
                "line 5: ${ is not followed by a variable name ([A-Za-z_][A-Za-z0-9_]*) and }",
                "{password}"
            );
        }
        let kon = parse(&BASIC.replace("${KON_PASSWORD}", "$HOME pa$$")).unwrap();
        assert!(
            matches!(kon.credentials, Credentials::Basic { password, .. } if password == "$HOME pa$$")
        );
    }

    #[test]
    fn a_template_is_judged_without_the_environment() {
        let json = BASIC
            .replace(
                "https://konnektor.example.com:8443",
                "https://${HOST}:${PORT}",
            )
            .replace("\"ru\"", "\"${TI_ENV}\"")
            .replace(
                "\"insecureSkipVerify\": true",
                "\"insecureSkipVerify\": ${YES}",
            );
        let kon = Dotkon::parse_template(json.as_bytes()).unwrap();
        assert_eq!(kon.url, "https://${HOST}:${PORT}");
        assert_eq!(kon.env, None);
        let err = Dotkon::parse_template(
            json.replace("https://${HOST}:${PORT}", "ftp://x")
                .as_bytes(),
        )
        .unwrap_err();
        assert!(err.problems[0].starts_with("\"url\" must be"), "{err}");
    }

    #[test]
    fn collects_every_problem() {
        let err = parse(r#"{"env": "xx", "trustStore": ["!!"]}"#).unwrap_err();
        assert_eq!(
            err.problems,
            [
                "\"url\" is required",
                "\"mandantId\" is required",
                "\"workplaceId\" is required",
                "\"clientSystemId\" is required",
                "\"env\" must be one of ru, tu, pu (got \"xx\")",
                "\"credentials\" is required",
                "\"trustStore[0]\" is not a base64 DER certificate",
            ]
        );
        let err = parse(&BASIC.replace("https://konnektor.example.com:8443", "ftp:x")).unwrap_err();
        assert!(err.problems[0].starts_with("\"url\" must be"), "{err}");
    }

    #[test]
    fn pkcs12_data_is_decoded_mime_tolerant() {
        let json = BASIC.replace(
            r#"{"type": "basic", "username": "${KON_USER}", "password": "${KON_PASSWORD}"}"#,
            r#"{"type": "pkcs12", "data": "MIIB\nAAA=", "password": "00"}"#,
        );
        let kon = parse(&json).unwrap();
        assert_eq!(
            kon.credentials,
            Credentials::Pkcs12 {
                data: vec![0x30, 0x82, 0x01, 0, 0],
                password: "00".into()
            }
        );
        assert_eq!(kon.authorization(), None);
    }

    #[test]
    fn credentials_type_none_authenticates_neither_by_header_nor_by_certificate() {
        let json = BASIC.replace(
            r#"{"type": "basic", "username": "${KON_USER}", "password": "${KON_PASSWORD}"}"#,
            r#"{"type": "none"}"#,
        );
        let kon = parse(&json).unwrap();
        assert_eq!(kon.credentials, Credentials::None);
        assert_eq!(kon.authorization(), None);
        let err = parse(&json.replace("\"none\"", "\"anonymous\"")).unwrap_err();
        assert!(
            err.problems[0].contains("must be basic, pkcs12 or none"),
            "{err}"
        );
    }

    #[test]
    fn basic_authorization_header() {
        let kon = parse(&BASIC.replace("${KON_PASSWORD}", "pw")).unwrap();
        assert_eq!(kon.authorization().unwrap(), "Basic dXNlcjpwdw==");
    }
}
