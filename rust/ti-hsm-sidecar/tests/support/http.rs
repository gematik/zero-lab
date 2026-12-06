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

//! A client of the HTTP mapping for the tests: one request per connection, JSON in and out,
//! and the client's TLS of a test CA.

#![allow(dead_code, reason = "each test binary uses a part of the helpers")]

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use base64ct::{Base64, Encoding as _};
use hyper::Method;
use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use super::pki::Issued;

/// A request over `io`: its status and its body as JSON.
pub async fn json<I>(io: I, method: Method, path: &str, body: Option<Value>) -> (u16, Value)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (status, body) =
        ti_hsm_sidecar::transport::http::call(io, method, path, body.map(|body| body.to_string()))
            .await
            .unwrap_or_else(|e| panic!("{path}: {e}"));
    let body = serde_json::from_str(&body).unwrap_or_else(|e| panic!("{path}: {e}: {body}"));
    (status, body)
}

/// The code of a `google.rpc.Status`, checked against the HTTP status it maps to.
pub fn code(answer: &(u16, Value)) -> u64 {
    let code = answer.1["code"]
        .as_u64()
        .unwrap_or_else(|| panic!("not a google.rpc.Status: {}", answer.1));
    let http = match code {
        3 | 9 => 400,
        5 => 404,
        7 => 403,
        8 => 429,
        12 => 501,
        13 => 500,
        14 => 503,
        16 => 401,
        _ => 0,
    };
    assert_eq!(answer.0, http, "{}", answer.1);
    code
}

/// A bytes field of a response.
pub fn bytes(value: &Value) -> Vec<u8> {
    Base64::decode_vec(
        value
            .as_str()
            .unwrap_or_else(|| panic!("not bytes: {value}")),
    )
    .unwrap()
}

/// The client's TLS: the server's certificate from `ca`, and `client`'s, if any.
pub fn client(ca: &str, client: Option<&Issued>) -> Arc<rustls::ClientConfig> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        ti_hsm_sidecar::transport::tls::provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots);
    let config = match client {
        Some(client) => builder
            .with_client_auth_cert(
                CertificateDer::pem_slice_iter(client.cert.as_bytes())
                    .collect::<Result<_, _>>()
                    .unwrap(),
                PrivateKeyDer::from_pem_slice(client.key.as_bytes()).unwrap(),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    Arc::new(config)
}

/// A TLS connection to `address` as `localhost`.
pub async fn tls(
    address: SocketAddr,
    config: &Arc<rustls::ClientConfig>,
) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(address).await?;
    tokio_rustls::TlsConnector::from(Arc::clone(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
}
