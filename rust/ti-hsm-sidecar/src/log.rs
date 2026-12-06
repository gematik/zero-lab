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

//! Log lines as JSON objects on stdout, in the shape of Go's `log/slog` JSONHandler, so that
//! Rust and Go servers feed one log schema (servers.md): `time` (RFC 3339, nanoseconds, UTC),
//! `level` (`DEBUG`, `INFO`, `WARN`, `ERROR`), `msg`, then the attributes in the order given.
//!
//! ```text
//! {"time":"2026-12-03T16:10:31.123456789Z","level":"INFO","msg":"ti-hsm-pkcs11-sidecar started","sessions":4}
//! ```
//!
//! Values are structured, never formatted into the message; none of them may carry key
//! material, a PIN or data that was signed or encrypted. A server's own lines only: answers to
//! a person or a probe (`ti-hsm-pkcs11-sidecar health`, usage) stay plain text on stderr.

use std::fmt::Write as _;
use std::io::Write as _;

/// How much a line matters, as slog names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// `DEBUG`
    Debug,
    /// `INFO`
    Info,
    /// `WARN`
    Warn,
    /// `ERROR`
    Error,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }
}

/// An attribute's value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// A string.
    Str(String),
    /// A whole number.
    Int(i64),
    /// A whole number that is never negative.
    UInt(u64),
    /// A truth value.
    Bool(bool),
}

impl From<&str> for Value {
    fn from(s: &str) -> Value {
        Value::Str(s.to_owned())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Value {
        Value::Str(s)
    }
}

impl From<&String> for Value {
    fn from(s: &String) -> Value {
        Value::Str(s.clone())
    }
}

impl From<u64> for Value {
    fn from(n: u64) -> Value {
        Value::UInt(n)
    }
}

impl From<usize> for Value {
    fn from(n: usize) -> Value {
        Value::UInt(u64::try_from(n).unwrap_or(u64::MAX))
    }
}

impl From<i64> for Value {
    fn from(n: i64) -> Value {
        Value::Int(n)
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Value {
        Value::Bool(b)
    }
}

/// The line for `time`, without its newline.
#[must_use]
pub fn line(time: jiff::Timestamp, level: Level, msg: &str, attrs: &[(&str, Value)]) -> String {
    let mut out = String::with_capacity(96 + msg.len());
    out.push_str("{\"time\":");
    push_str(&mut out, &time.to_string());
    out.push_str(",\"level\":");
    push_str(&mut out, level.name());
    out.push_str(",\"msg\":");
    push_str(&mut out, msg);
    for (key, value) in attrs {
        out.push(',');
        push_str(&mut out, key);
        out.push(':');
        match value {
            Value::Str(s) => push_str(&mut out, s),
            Value::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Value::UInt(n) => {
                let _ = write!(out, "{n}");
            }
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        }
    }
    out.push('}');
    out
}

/// `s` as a JSON string, escaped as serde_json escapes it.
fn push_str(out: &mut String, s: &str) {
    match serde_json::to_string(s) {
        Ok(quoted) => out.push_str(&quoted),
        // A str always serialises; this keeps the line valid JSON if it ever did not.
        Err(_) => out.push_str("\"\""),
    }
}

/// Writes a line for now to stdout. A line that cannot be written is lost, as with any
/// logger whose stdout is gone; the server goes on.
pub fn log(level: Level, msg: &str, attrs: &[(&str, Value)]) {
    let mut text = line(jiff::Timestamp::now(), level, msg, attrs);
    text.push('\n');
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(text.as_bytes());
    let _ = stdout.flush();
}

/// A line at `INFO`.
pub fn info(msg: &str, attrs: &[(&str, Value)]) {
    log(Level::Info, msg, attrs);
}

/// A line at `WARN`.
pub fn warn(msg: &str, attrs: &[(&str, Value)]) {
    log(Level::Warn, msg, attrs);
}

/// A line at `ERROR`.
pub fn error(msg: &str, attrs: &[(&str, Value)]) {
    log(Level::Error, msg, attrs);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at() -> jiff::Timestamp {
        "2026-12-03T16:10:31.123456789Z".parse().unwrap()
    }

    /// TASK-484: a line is one JSON object with Go slog's keys first, in its order, and the
    /// attributes after them in the order given.
    #[test]
    fn task_484_a_line_has_slogs_shape() {
        let text = line(
            at(),
            Level::Info,
            "ti-hsm-pkcs11-sidecar started",
            &[
                ("sessions", 4usize.into()),
                ("token", "test-hsm".into()),
                ("pinned", true.into()),
            ],
        );
        assert_eq!(
            text,
            r#"{"time":"2026-12-03T16:10:31.123456789Z","level":"INFO","msg":"ti-hsm-pkcs11-sidecar started","sessions":4,"token":"test-hsm","pinned":true}"#
        );
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["level"], "INFO");
        assert_eq!(parsed["sessions"], 4);
    }

    /// TASK-484: a whole second keeps no fraction, as Go's RFC3339Nano drops trailing zeros,
    /// and every level has slog's name.
    #[test]
    fn task_484_time_and_levels_as_slog_writes_them() {
        let whole: jiff::Timestamp = "2026-12-03T16:10:31Z".parse().unwrap();
        assert!(
            line(whole, Level::Warn, "m", &[])
                .starts_with(r#"{"time":"2026-12-03T16:10:31Z","level":"WARN""#)
        );
        for (level, name) in [
            (Level::Debug, "DEBUG"),
            (Level::Info, "INFO"),
            (Level::Warn, "WARN"),
            (Level::Error, "ERROR"),
        ] {
            let parsed: serde_json::Value =
                serde_json::from_str(&line(at(), level, "m", &[])).unwrap();
            assert_eq!(parsed["level"], name);
        }
    }

    /// TASK-484: whatever a message or a value holds, the line stays one line of valid JSON:
    /// quotes, backslashes, newlines and control characters are escaped.
    #[test]
    fn task_484_values_cannot_break_the_line() {
        let nasty = "a \"quote\", a \\ backslash,\na newline, a \u{1} control and ünïcödé";
        let text = line(at(), Level::Error, nasty, &[("error", nasty.into())]);
        assert!(!text.contains('\n'));
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["msg"], nasty);
        assert_eq!(parsed["error"], nasty);
    }
}
