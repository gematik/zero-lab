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

//! The HTTP/2 connection to an HSM proxy that gRPC calls go over: TCP, with the sidecar's TLS
//! client or in plaintext the operator accepts (servers.md rule 29). One connection carries
//! every call; a connection that closed is dialled again by the next call.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tonic::body::Body;
use tonic::codegen::http::{Request, Response};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// How the connection is made.
#[derive(Clone)]
pub(crate) enum Dial {
    /// TLS to `authority`, verified for `name`.
    Tls {
        /// `host:port`.
        authority: String,
        /// The name the server's certificate must carry.
        name: ServerName<'static>,
        /// The client's TLS, with ALPN h2.
        config: Arc<rustls::ClientConfig>,
    },
    /// Plaintext to `authority`, accepted by the operator.
    Plaintext {
        /// `host:port`.
        authority: String,
    },
}

/// A tower service of HTTP/2 requests over one connection, made when first needed and again
/// when it closed.
#[derive(Clone)]
pub(crate) struct Channel {
    dial: Arc<Dial>,
    sender: Arc<Mutex<Option<SendRequest<Body>>>>,
}

impl Channel {
    pub(crate) fn new(dial: Dial) -> Channel {
        Channel {
            dial: Arc::new(dial),
            sender: Arc::new(Mutex::new(None)),
        }
    }

    async fn sender(&self) -> Result<SendRequest<Body>, BoxError> {
        let mut held = self.sender.lock().await;
        if let Some(sender) = held.as_ref()
            && !sender.is_closed()
        {
            return Ok(sender.clone());
        }
        let sender = connect(&self.dial).await?;
        *held = Some(sender.clone());
        Ok(sender)
    }
}

async fn connect(dial: &Dial) -> Result<SendRequest<Body>, BoxError> {
    let builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    match dial {
        Dial::Plaintext { authority } => {
            let tcp = TcpStream::connect(authority.as_str()).await?;
            tcp.set_nodelay(true)?;
            let (sender, connection) = builder.handshake(TokioIo::new(tcp)).await?;
            // The connection ends with an error when the far end goes; the next call dials.
            tokio::spawn(async move {
                let _ended = connection.await;
            });
            Ok(sender)
        }
        Dial::Tls {
            authority,
            name,
            config,
        } => {
            let tcp = TcpStream::connect(authority.as_str()).await?;
            tcp.set_nodelay(true)?;
            let tls = tokio_rustls::TlsConnector::from(Arc::clone(config))
                .connect(name.clone(), tcp)
                .await?;
            if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
                return Err("the HSM proxy did not agree to HTTP/2 (ALPN h2)".into());
            }
            let (sender, connection) = builder.handshake(TokioIo::new(tls)).await?;
            tokio::spawn(async move {
                let _ended = connection.await;
            });
            Ok(sender)
        }
    }
}

impl tonic::codegen::Service<Request<Body>> for Channel {
    type Response = Response<Incoming>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<Body>) -> Self::Future {
        let channel = self.clone();
        Box::pin(async move {
            let mut sender = channel.sender().await?;
            sender.ready().await?;
            Ok(sender.send_request(request).await?)
        })
    }
}
