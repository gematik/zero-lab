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

//! The challenge–response at the authorization endpoint: fetching the challenge the
//! relying party's authorization URL yields, answering it with the card's signature,
//! and reading the code out of the redirect.

use jwz::header::HeaderParams;
use jwz::jwa::{ContentEncryptionAlgorithm, KeyEncryptionAlgorithm};
use jwz::jwe::{self, EncryptionKey};
use jwz::jwk::Jwk;
use jwz::jws::{self, Jws};
use jwz::jwt::Claims;
use jwz::keys::AsyncSigner;
use serde_json::{Value, json};
use ti_types::Timestamp;

use crate::clock::Now;
use crate::discovery::{self, Metadata};
use crate::error::{Error, IdpError};
use crate::http::{Request, Response};
use crate::query;

/// What the IDP sent for an authorization request: the challenge to sign and what the
/// user is asked to consent to.
#[derive(Clone, Debug)]
pub struct Challenge {
    /// The `CHALLENGE_TOKEN`, a JWS by `PuK_IDP_SIG`, as received (it is signed over
    /// as is).
    pub token: String,
    /// `user_consent`: `requested_scopes` and `requested_claims`, as sent.
    pub user_consent: Value,
    /// The challenge's `exp`, which the response's JWE repeats.
    pub exp: u64,
    /// The challenge's claims (`client_id`, `state`, `nonce`, `scope`, …).
    pub claims: Value,
}

/// `authorization_url` must have the origin of the IDP-Dienst's `authorization_endpoint`
/// in its signed discovery document: the card signs for that IDP only, and nothing is
/// fetched from another.
///
/// # Errors
///
/// [`Error::Malformed`] naming both URLs' origins otherwise.
pub fn at_idp(authorization_url: &str, authorization_endpoint: &str) -> Result<(), Error> {
    let (given, expected) = (origin(authorization_url), origin(authorization_endpoint));
    if !given.is_empty() && given.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(Error::malformed(
            "authorization URL",
            format!("{given} is not the IDP-Dienst's authorization endpoint at {expected}"),
        ))
    }
}

/// The scheme and authority of `url`, user information included, so that a URL naming
/// a user before the IDP's host never matches it.
fn origin(url: &str) -> &str {
    let Some(scheme) = url.find("://") else {
        return "";
    };
    let after = scheme + 3;
    let end = url[after..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |i| after + i);
    &url[..end]
}

/// The request for the challenge: the relying party's authorization URL, fetched
/// without following redirects.
pub fn request(authorization_url: &str) -> Request {
    Request::get(authorization_url)
}

/// The challenge in `response`, verified with `puk_idp_sig` and valid at the time `now`
/// reads.
///
/// # Errors
///
/// [`Error::Idp`] when the IDP refused (a `302` with `error`, or a JSON error body);
/// [`Error::Status`] for another status; [`Error::Jose`] if the challenge does not
/// verify or is not valid at `now`; [`Error::Malformed`] otherwise.
pub fn parse(
    response: &Response,
    puk_idp_sig: &Jwk,
    now: impl Fn() -> Timestamp,
) -> Result<Challenge, Error> {
    if let Some(error) = refusal(response) {
        return Err(Error::Idp(error));
    }
    discovery::expect_ok("challenge", response)?;
    let body: Value =
        serde_json::from_slice(&response.body).map_err(|e| Error::malformed("challenge", e))?;
    let token = body
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::malformed("challenge", "no `challenge` member"))?
        .to_owned();
    let user_consent = body.get("user_consent").cloned().unwrap_or(Value::Null);
    let registry = ti_jwz::registry();
    let profile = ti_jwz::ti_legacy();
    let jws = Jws::parse(&token, &profile.policy, &registry).map_err(Error::jose("challenge"))?;
    // gemSpec_IDP_Frontend A_19908: the challenge's signature is checked against the
    // IDP's current signing key.
    let key = discovery::verifier_from_jwk(puk_idp_sig, jws.algorithm(), &registry)?;
    let verified = jws
        .verify(&key)
        .map_err(Error::jose("challenge signature"))?;
    let claims = Claims::parse(verified.payload()).map_err(Error::jose("challenge claims"))?;
    claims
        .validate(&profile.claims, &Now(&now))
        .map_err(Error::jose("challenge validity"))?;
    let exp = claims
        .exp()
        .map_err(Error::jose("challenge exp"))?
        .ok_or_else(|| Error::malformed("challenge", "no exp"))?;
    let claims: Value =
        serde_json::from_slice(verified.payload()).map_err(|e| Error::malformed("challenge", e))?;
    Ok(Challenge {
        token,
        user_consent,
        exp,
        claims,
    })
}

/// The IDP's error in a redirect's query, if the response is one (RFC 6749 §4.1.2.1).
fn refusal(response: &Response) -> Option<IdpError> {
    if !(300..400).contains(&response.status) {
        return None;
    }
    let location = response.header("location")?;
    IdpError::from_query(&query::pairs(location))
}

/// The answer to `challenge`: the nested JWT `{"njwt": challenge}` signed by `signer`
/// (`alg` the signer's, `BP256R1` for today's cards; `typ JWT`, `cty NJWT`, `x5c` the
/// AUT certificate `certificate_der`), wrapped as `{"njwt": …}` in a JWE for
/// `puk_idp_enc` (`ECDH-ES`, `A256GCM`, `cty NJWT`, `exp` of the challenge), posted
/// as `signed_challenge` to the authorization endpoint (gemSpec_IDP_Frontend A_20700,
/// A_20526; the IDP checks the `exp` before decrypting, gemSpec_IDP_Dienst A_20699).
/// `signer` may answer asynchronously, as a card does through the Konnektor; every
/// `Signer` is an `AsyncSigner`.
///
/// # Errors
///
/// [`Error::SignerAlgorithm`] if the signer's algorithm is not one the IDP accepts
/// (`BP256R1`); [`Error::Jose`] for a signing or encryption failure.
pub async fn respond(
    challenge: &Challenge,
    signer: &dyn AsyncSigner,
    certificate_der: &[u8],
    puk_idp_enc: &Jwk,
    metadata: &Metadata,
) -> Result<Request, Error> {
    if signer.algorithm() != ti_jwz::brainpool::BP256R1 {
        return Err(Error::SignerAlgorithm {
            found: signer.algorithm().as_str().to_owned(),
            needed: "BP256R1",
        });
    }
    let nested = json!({ "njwt": challenge.token });
    let params = HeaderParams::new()
        .typ("JWT")
        .cty("NJWT")
        .x5c(&[certificate_der]);
    let registry = ti_jwz::registry();
    // ti_legacy for BP256R1; the IDP's encryption key is on BP-256, which no TI profile
    // lists for key agreement because none decrypts brainpool JWE, so this request adds
    // it for its own encryption only.
    let profile = ti_jwz::ti_legacy().with(&ti_jwz::BRAINPOOL_KEY_AGREEMENT);
    let nested_jws = jws::sign_async(
        nested.to_string().as_bytes(),
        params,
        signer,
        &profile.policy,
        &registry,
    )
    .await
    .map_err(Error::jose("signed challenge"))?;
    let plaintext = json!({ "njwt": nested_jws }).to_string();
    let backend = discovery::backend();
    let params = HeaderParams::new()
        .cty("NJWT")
        .param("exp", Value::from(challenge.exp))
        .map_err(Error::jose("signed challenge header"))?;
    let encrypted = jwe::encrypt(
        plaintext.as_bytes(),
        ContentEncryptionAlgorithm::A256GCM,
        &jwe::Recipient {
            alg: KeyEncryptionAlgorithm::ECDH_ES,
            key: EncryptionKey::Public(puk_idp_enc),
            header: params,
        },
        &profile.policy,
        &registry,
        backend.as_ref(),
    )
    .map_err(Error::jose("signed challenge encryption"))?;
    // A compact JWE is base64url and dots: nothing to percent-encode.
    Ok(Request::post_form(
        &metadata.authorization_endpoint,
        format!("signed_challenge={encrypted}"),
    ))
}

/// Where the IDP sends the user after the challenge was answered: the relying party's
/// redirect URI with the authorization code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeRedirect {
    /// The `Location` as sent.
    pub url: String,
    /// `code`.
    pub code: String,
    /// `state`, when the relying party sent one.
    pub state: Option<String>,
}

/// The code in the `302` that answers [`respond`]'s request (RFC 6749 §4.1.2).
///
/// # Errors
///
/// [`Error::Idp`] when the redirect or the body carries the IDP's error;
/// [`Error::Status`] for a status that is not a redirect; [`Error::Malformed`] for a
/// redirect without `code`.
pub fn code(response: &Response) -> Result<CodeRedirect, Error> {
    if let Some(error) = refusal(response) {
        return Err(Error::Idp(error));
    }
    if !(300..400).contains(&response.status) {
        return Err(IdpError::from_body(response.status, &response.body).map_or(
            Error::Status {
                what: "signed challenge",
                status: response.status,
            },
            Error::Idp,
        ));
    }
    let url = response
        .header("location")
        .ok_or_else(|| Error::malformed("code redirect", "no Location"))?
        .to_owned();
    let pairs = query::pairs(&url);
    let get = |name: &str| {
        pairs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    // An empty code is none: it would only be refused one step later, by the token endpoint.
    let code = get("code")
        .filter(|code| !code.is_empty())
        .ok_or_else(|| Error::malformed("code redirect", "no code in Location"))?;
    Ok(CodeRedirect {
        state: get("state"),
        url,
        code,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redirect(location: &str) -> Response {
        Response {
            status: 302,
            headers: vec![("Location".to_owned(), location.to_owned())],
            body: Vec::new(),
        }
    }

    /// `code` is required in the authorization response.
    #[test]
    fn rfc_6749_4_1_2_a_redirect_without_a_code_value_has_no_code() {
        for location in [
            "https://rp.example/cb?code&state=s",
            "https://rp.example/cb?code=&state=s",
            "https://rp.example/cb?state=s",
        ] {
            assert!(
                matches!(code(&redirect(location)), Err(Error::Malformed { .. })),
                "{location}"
            );
        }
        let found = code(&redirect("https://rp.example/cb?code=c1&state=s")).unwrap();
        assert_eq!(
            (found.code.as_str(), found.state.as_deref()),
            ("c1", Some("s"))
        );
    }
}
