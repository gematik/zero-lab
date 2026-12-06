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

//! The inner HTTP/1.1 request a record carries (A_26927), written so that the server can
//! tell where it ends (doc-9 R13).
//!
//! The server reads the plaintext as one request. A body it cannot delimit could carry a
//! second request behind the first (RFC 9112 §6.3), and a line break in a field could add a
//! header the caller never set. So the length is always `Content-Length`, written here from
//! the body, and a caller's `Content-Length`, `Transfer-Encoding` or `Host`, a header that
//! governs the connection rather than the request (RFC 9110 §7.6.1, §10.1.1, §7.8; RFC
//! 9112 §9.6), or any control character, is refused rather than repaired.

use crate::error::Error;

/// A_26927: one HTTP/1.1 request, `method target`, `Host: host`, the caller's headers and
/// `Content-Length` of `body`.
///
/// # Errors
///
/// [`Error::Framing`] for a method that is not a token, a target that is not an
/// origin-form path, a header that sets the framing or the host itself, and a name or
/// value with a control character.
pub fn request(
    method: &str,
    target: &str,
    host: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Vec<u8>, Error> {
    if method.is_empty() || !method.bytes().all(is_tchar) {
        return Err(Error::Framing("method"));
    }
    if !target.starts_with('/') || !target.bytes().all(is_visible) {
        return Err(Error::Framing("request target"));
    }
    if host.is_empty() || !host.bytes().all(is_visible) {
        return Err(Error::Framing("host"));
    }
    let mut out = Vec::with_capacity(body.len() + 256);
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in headers {
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(Error::Framing("header name"));
        }
        if FORBIDDEN
            .iter()
            .any(|framing| name.eq_ignore_ascii_case(framing))
        {
            return Err(Error::Framing("a header the client sets itself"));
        }
        if !value
            .bytes()
            .all(|b| b == b'\t' || is_visible(b) || b == b' ')
        {
            return Err(Error::Framing("header value"));
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Content-Length: ");
    out.extend_from_slice(body.len().to_string().as_bytes());
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    Ok(out)
}

/// Headers the client writes itself, and those of the connection: the inner request has
/// none of its own, and `Expect` or `Upgrade` would have the server answer something other
/// than the one response the record carries.
const FORBIDDEN: [&str; 8] = [
    "content-length",
    "transfer-encoding",
    "host",
    "connection",
    "expect",
    "te",
    "trailer",
    "upgrade",
];

/// RFC 9110 §5.6.2: a character of a token.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// A visible ASCII character, no space and no control character.
fn is_visible(b: u8) -> bool {
    b.is_ascii_graphic()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// doc-9 R13: every request carries its length, a body or not.
    #[test]
    fn the_inner_request_always_carries_its_length() {
        let get = request("GET", "/metadata", "pep.example", &[], b"").unwrap();
        assert_eq!(
            get,
            b"GET /metadata HTTP/1.1\r\nHost: pep.example\r\nContent-Length: 0\r\n\r\n"
        );
        let post = request(
            "POST",
            "/fhir",
            "pep.example",
            &[("Content-Type", "application/json")],
            b"{}",
        )
        .unwrap();
        assert!(post.ends_with(b"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"));
    }

    /// RFC 9110 §5.6.2.
    /// doc-9 R13, RFC 9112 §6.3: the caller cannot set the framing, the host or the
    /// connection, nor smuggle a line break into a field.
    #[test]
    fn framing_headers_and_line_breaks_are_refused() {
        for (name, value) in [
            ("Content-Length", "5"),
            ("transfer-encoding", "chunked"),
            ("HOST", "other"),
            ("Connection", "close"),
            ("expect", "100-continue"),
            ("TE", "trailers"),
            ("Trailer", "X-A"),
            ("Upgrade", "h2c"),
            ("X-A", "1\r\nContent-Length: 9"),
            ("X-A\r\nX-B", "1"),
            ("", "1"),
            ("X A", "1"),
        ] {
            assert!(
                matches!(
                    request("GET", "/", "h", &[(name, value)], b""),
                    Err(Error::Framing(_))
                ),
                "{name:?}: {value:?}"
            );
        }
        for (method, target, host) in [
            ("GE T", "/", "h"),
            ("GET", "http://h/", "h"),
            ("GET", "/ x", "h"),
            ("GET", "/\r\n", "h"),
            ("GET", "/", ""),
            ("GET", "/", "h\r\nX: 1"),
        ] {
            assert!(
                matches!(
                    request(method, target, host, &[], b""),
                    Err(Error::Framing(_))
                ),
                "{method:?} {target:?} {host:?}"
            );
        }
    }
}
