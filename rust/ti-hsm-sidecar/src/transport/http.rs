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

//! The HTTP transport: the google.api.http mapping `hsm-proxy.proto` declares for
//! `gematik.zetaguard.hsmproxy.v1.HsmProxyService` (gemSpec_ZETA A_28829), over HTTP/1.1 on
//! the listeners of [`super::Listener`], as `docs/http-profile.md` fixes what the mapping
//! leaves open (rules HP-1 to HP-10).
//!
//! This module only routes, decodes ([`wire`]), calls [`HsmProxy`] on tokio's blocking pool
//! and encodes; it decides nothing about keys. Enum values the proto does not define, and
//! `UNSPECIFIED` where an algorithm is asked for, are refused, as ngx_pep's `hsm_sim` refuses
//! them.

pub mod wire;

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hyper::body::Incoming;
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE, HOST, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UnixStream};

use super::tls::{Peer, TlsListener};
use super::{Bound, Listener};
use crate::backend::Sealed;
use crate::health::{Change, HealthState, Outcome};
use crate::service::{Digest, Failure, FailureKind, HsmProxy, MAX_DATA_LEN};
use wire::{Code, Status};

/// The largest request body read (HP-7): two inputs of [`MAX_DATA_LEN`] in base64, which
/// grows them by a third, and room for the other fields.
pub const MAX_BODY_LEN: usize = (2 * MAX_DATA_LEN).div_ceil(3) * 4 + 4096;

/// The largest request head read (HP-7); hyper takes nothing below 8 KiB.
const MAX_HEAD_LEN: usize = 16 * 1024;

/// How long a client has to send a request's head, and then its body (HP-7, rule 24).
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// How long connections that are still open get to close once the calls in flight are
/// answered at the end.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// The longest one background check may take before it counts as no answer, as
/// zeta-authserver-go bounds its checks; shorter where the interval is.
const MAX_ROUND: Duration = Duration::from_secs(3);

/// How many rounds in a row one check may stay without an answer before the sidecar ends
/// (TASK-492): the call is blocked in the module, holds its session and cannot be cancelled,
/// and the module cannot be initialised again beside it, so only a new process recovers.
const STUCK_ROUNDS: u32 = 3;

fn status(failure: Failure) -> Status {
    let code = match failure.kind {
        FailureKind::InvalidArgument => Code::InvalidArgument,
        FailureKind::NotFound => Code::NotFound,
        FailureKind::FailedPrecondition => Code::FailedPrecondition,
        FailureKind::Unimplemented => Code::Unimplemented,
        FailureKind::Unavailable => Code::Unavailable,
        _ => Code::Internal,
    };
    Status::new(code, failure.message)
}

fn aes_256_gcm(algorithm: i32) -> Result<(), Status> {
    if algorithm == 1 {
        Ok(())
    } else {
        Err(Status::invalid("algorithm is AES_256_GCM"))
    }
}

fn digest(algorithm: i32) -> Result<Digest, Status> {
    match algorithm {
        0 => Ok(Digest::None),
        1 => Ok(Digest::Sha256),
        2 => Ok(Digest::Sha384),
        3 => Ok(Digest::Sha512),
        _ => Err(Status::invalid("algorithm is not a DigestAlgorithm")),
    }
}

/// The operations of the mapping (HP-1).
#[derive(Debug, PartialEq, Eq)]
enum Route {
    Sign,
    PublicKey(String),
    Encrypt,
    Decrypt,
    Certificate(String),
    Health,
}

/// The operation `method` and `uri` name: the six pairs of the annotations, nothing else
/// (HP-1); a query is refused, since no field is left for one (HP-6), and a key_id in the
/// path is held to HP-5.
fn route(method: &Method, uri: &Uri) -> Result<Route, Status> {
    let path = uri.path();
    let in_path = |prefix: &str| {
        path.strip_prefix(prefix)
            .filter(|segment| !segment.contains('/'))
    };
    let found = if *method == Method::POST {
        match path {
            "/v1/sign" => Some(Route::Sign),
            "/v1/encrypt" => Some(Route::Encrypt),
            "/v1/decrypt" => Some(Route::Decrypt),
            _ => None,
        }
    } else if *method == Method::GET {
        if path == "/v1/health" {
            Some(Route::Health)
        } else if let Some(key_id) = in_path("/v1/keys/") {
            Some(Route::PublicKey(wire::key_id(key_id.to_owned())?))
        } else if let Some(key_id) = in_path("/v1/certs/") {
            Some(Route::Certificate(wire::key_id(key_id.to_owned())?))
        } else {
            None
        }
    } else {
        None
    };
    let found =
        found.ok_or_else(|| Status::new(Code::NotFound, "no operation of the interface there"))?;
    if uri.query().is_some() {
        return Err(Status::invalid("the interface takes no query parameters"));
    }
    Ok(found)
}

/// A body with a JSON object comes as `application/json`, at most with `charset=utf-8`
/// (HP-6).
fn json_content(request: &Request<Incoming>) -> Result<(), Status> {
    let refused = || Status::invalid("the body is application/json");
    let value = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(refused)?;
    let mut parts = value.split(';').map(str::trim);
    if !parts
        .next()
        .is_some_and(|media| media.eq_ignore_ascii_case("application/json"))
    {
        return Err(refused());
    }
    for parameter in parts {
        let Some((name, value)) = parameter.split_once('=') else {
            return Err(refused());
        };
        let value = value.trim().trim_matches('"');
        if !(name.trim().eq_ignore_ascii_case("charset") && value.eq_ignore_ascii_case("utf-8")) {
            return Err(refused());
        }
    }
    Ok(())
}

/// The body of `body`, at most `limit` bytes (HP-7).
async fn read_body(mut body: Incoming, limit: usize) -> Result<Vec<u8>, Status> {
    use hyper::body::Body as _;
    let mut read = Vec::new();
    loop {
        let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await;
        match frame {
            None => return Ok(read),
            Some(Err(_)) => return Err(Status::invalid("the body could not be read")),
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    if read.len() + data.len() > limit {
                        return Err(Status::new(
                            Code::ResourceExhausted,
                            format!("a request body is at most {limit} bytes"),
                        ));
                    }
                    read.extend_from_slice(&data);
                }
            }
        }
    }
}

/// What every connection shares.
struct Shared {
    proxy: Arc<HsmProxy>,
    state: Arc<HealthState>,
    /// Operations that reached the store and have not been answered; the end waits for them.
    in_flight: AtomicUsize,
}

/// Counts one operation in flight while it lives.
struct InFlight<'a>(&'a AtomicUsize);

impl<'a> InFlight<'a> {
    fn enter(count: &'a AtomicUsize) -> InFlight<'a> {
        count.fetch_add(1, Ordering::SeqCst);
        InFlight(count)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Who calls over one connection: the listener's TLS and what the client certificate named;
/// no TLS where the transport cannot tell callers apart, and no key is restricted then.
#[derive(Clone)]
struct Caller {
    tls: Option<Arc<TlsListener>>,
    peer: Option<Peer>,
}

impl Caller {
    /// Over mTLS, only a client certificate of the allowlist may call (HP-9).
    fn admitted(&self) -> Result<(), Status> {
        match &self.tls {
            Some(tls) if !tls.admits(self.peer.as_ref()) => Err(Status::new(
                Code::Unauthenticated,
                "a client certificate naming an admitted identity is required",
            )),
            _ => Ok(()),
        }
    }

    /// Refuses a caller the keys file in force does not name for `key_id` (A_28830, HP-9).
    /// Without mTLS no key is restricted: a keys file that restricts one is not taken then.
    fn may_use(&self, proxy: &HsmProxy, key_id: &str) -> Result<(), Status> {
        let names = self.peer.as_ref().map_or(&[][..], Peer::names);
        match &self.tls {
            Some(tls) if tls.is_mutual() && !proxy.admits(key_id, names) => Err(Status::new(
                Code::PermissionDenied,
                format!("the caller may not use the key {key_id}"),
            )),
            _ => Ok(()),
        }
    }
}

impl Shared {
    async fn run<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&HsmProxy) -> Result<T, Failure> + Send + 'static,
    ) -> Result<T, Status> {
        let proxy = Arc::clone(&self.proxy);
        tokio::task::spawn_blocking(move || operation(&proxy))
            .await
            .map_err(|_| Status::new(Code::Internal, "the operation did not finish"))?
            .map_err(status)
    }

    fn health(&self) -> Result<String, Status> {
        let health = self.proxy.health(self.state.serving(Instant::now()));
        wire::write(&wire::HealthCheckResponse {
            status: if health.serving {
                "SERVING"
            } else {
                "NOT_SERVING"
            },
            version: health.version,
            hsm_info: health.hsm_info,
        })
    }

    async fn answer(&self, caller: &Caller, request: Request<Incoming>) -> Result<String, Status> {
        let route = route(request.method(), request.uri())?;
        let has_body = *request.method() == Method::POST;
        if has_body {
            json_content(&request)?;
        }
        let read = read_body(request.into_body(), MAX_BODY_LEN);
        let body = tokio::time::timeout(READ_TIMEOUT, read)
            .await
            .map_err(|_| Status::invalid("the body did not come in time"))??;
        if !has_body && !body.is_empty() {
            return Err(Status::invalid("this operation takes no body"));
        }
        if route == Route::Health {
            // HP-8: answered from the kept state, without a client certificate.
            return self.health();
        }
        caller.admitted()?;
        if self.state.ending() {
            return Err(Status::new(Code::Unavailable, "the sidecar is ending"));
        }
        let _in_flight = InFlight::enter(&self.in_flight);
        match route {
            Route::Sign => {
                let request = wire::sign_request(&body)?;
                caller.may_use(&self.proxy, &request.key_id)?;
                let digest = digest(request.algorithm)?;
                let wire::SignRequest { key_id, data, .. } = request;
                let (signature, key_id) = self
                    .run(move |proxy| Ok((proxy.sign(&key_id, &data, digest)?, key_id)))
                    .await?;
                wire::write(&wire::SignResponse { signature, key_id })
            }
            Route::PublicKey(key_id) => {
                caller.may_use(&self.proxy, &key_id)?;
                let key = self.run(move |proxy| proxy.public_key(&key_id)).await?;
                wire::write(&wire::GetPublicKeyResponse {
                    public_key_pem: key.pem,
                    public_key_der: key.der,
                    jwk_json: key.jwk_json,
                })
            }
            Route::Encrypt => {
                let request = wire::encrypt_request(&body)?;
                caller.may_use(&self.proxy, &request.key_id)?;
                aes_256_gcm(request.algorithm)?;
                let wire::EncryptRequest {
                    key_id,
                    plaintext,
                    associated_data,
                    ..
                } = request;
                let sealed = self
                    .run(move |proxy| proxy.encrypt(&key_id, &plaintext, &associated_data))
                    .await?;
                wire::write(&wire::EncryptResponse {
                    ciphertext: sealed.ciphertext,
                    iv: sealed.iv,
                    tag: sealed.tag,
                })
            }
            Route::Decrypt => {
                let request = wire::decrypt_request(&body)?;
                caller.may_use(&self.proxy, &request.key_id)?;
                aes_256_gcm(request.algorithm)?;
                let wire::DecryptRequest {
                    key_id,
                    ciphertext,
                    iv,
                    tag,
                    associated_data,
                    ..
                } = request;
                let sealed = Sealed {
                    iv,
                    ciphertext,
                    tag,
                };
                let plaintext = self
                    .run(move |proxy| proxy.decrypt(&key_id, &sealed, &associated_data))
                    .await?;
                wire::write(&wire::DecryptResponse { plaintext })
            }
            Route::Certificate(key_id) => {
                caller.may_use(&self.proxy, &key_id)?;
                let certificate = self.run(move |proxy| proxy.certificate(&key_id)).await?;
                wire::write(&wire::GetCertificateResponse {
                    certificate_pem: certificate.pem,
                    certificate_chain_pem: certificate.chain_pem,
                })
            }
            // Answered above, before the caller is asked for anything.
            Route::Health => self.health(),
        }
    }

    async fn handle(&self, caller: &Caller, request: Request<Incoming>) -> Response<String> {
        let (status, body) = match self.answer(caller, request).await {
            Ok(body) => (StatusCode::OK, body),
            Err(refused) => (
                StatusCode::from_u16(refused.code.http_status())
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                refused.to_json(),
            ),
        };
        let mut response = Response::new(body);
        *response.status_mut() = status;
        let headers = response.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        // Signatures, public keys and unwrapped keys are no business of a cache.
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}

/// Serves HTTP/1.1 on `io` until the client closes, or until `closing` turns, when the
/// connection ends after the response in progress.
async fn connection<I>(
    io: I,
    shared: Arc<Shared>,
    caller: Caller,
    mut closing: tokio::sync::watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |request| {
        let (shared, caller) = (Arc::clone(&shared), caller.clone());
        async move { Ok::<_, Infallible>(shared.handle(&caller, request).await) }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(READ_TIMEOUT)
        .max_buf_size(MAX_HEAD_LEN);
    let mut served = pin!(builder.serve_connection(TokioIo::new(io), service));
    // The guard `wait_for` returns is not Send; it is dropped inside.
    let closed = async move {
        let _ = closing.wait_for(|closing| *closing).await;
    };
    tokio::select! {
        _ = served.as_mut() => {}
        () = closed => {
            served.as_mut().graceful_shutdown();
            let _ = served.await;
        }
    }
}

/// A connection as it was accepted, before any handshake.
enum Accepted {
    Unix(UnixStream),
    Tcp(TcpStream),
}

async fn accept(bound: &Bound) -> io::Result<Accepted> {
    Ok(match bound {
        Bound::Unix(socket) => Accepted::Unix(socket.accept().await?.0),
        Bound::Tls(tcp, _) | Bound::Plaintext(tcp) => Accepted::Tcp(tcp.accept().await?.0),
    })
}

/// Serves the connections `bound` accepts, until `until` completes.
async fn accept_until(
    bound: &Bound,
    shared: &Arc<Shared>,
    closing: &tokio::sync::watch::Receiver<bool>,
    connections: &mut tokio::task::JoinSet<()>,
    until: impl Future<Output = ()>,
) {
    let mut until = pin!(until);
    loop {
        let accepted = tokio::select! {
            () = &mut until => return,
            accepted = accept(bound) => accepted,
        };
        // As with too many open files: the listener stays, and the next accept may work.
        let Ok(accepted) = accepted else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let (shared, closing) = (Arc::clone(shared), closing.clone());
        match (accepted, bound) {
            (Accepted::Tcp(stream), Bound::Tls(_, tls)) => {
                let tls = Arc::clone(tls);
                connections.spawn(async move {
                    // The handshake runs in the connection's task, so a slow one holds no
                    // other client back.
                    if let Some(stream) = tls.accept(stream).await {
                        let caller = Caller {
                            peer: stream.peer().cloned(),
                            tls: Some(tls),
                        };
                        connection(stream, shared, caller, closing).await;
                    }
                });
            }
            (Accepted::Tcp(stream), _) => {
                let caller = Caller {
                    tls: None,
                    peer: None,
                };
                connections.spawn(connection(stream, shared, caller, closing));
            }
            (Accepted::Unix(stream), _) => {
                let caller = Caller {
                    tls: None,
                    peer: None,
                };
                connections.spawn(connection(stream, shared, caller, closing));
            }
        }
    }
}

/// Serves `proxy` on `listener` until `shutdown` completes. A Unix socket is for owner and
/// group (mode 0660); a socket file left at its path is replaced only when nothing answers
/// on it, and any other file there is not.
///
/// The health is kept, never asked of the token by a probe (servers.md rule 31): every
/// `health_interval` a background check asks the token whether it answers
/// ([`HsmProxy::check`]), bounded to the interval and at most 3 s; a check still running at
/// the next tick is not started again but counts as no answer, and one still running after
/// three rounds ends `serve` with an error, without waiting for the requests in flight, for
/// the platform to start the sidecar again (TASK-492). `/v1/health` reads that state
/// ([`HealthState`]); a state older than three intervals is `NOT_SERVING`. The first check is
/// made once the listener is bound and before it serves, so a probe never sees a status
/// nobody checked.
///
/// When `shutdown` completes the state turns `NOT_SERVING` and the listener keeps answering
/// (HP-10): `/v1/health` says `NOT_SERVING`, every other operation is `UNAVAILABLE`, and the
/// operations in flight are answered. Then the listener closes and each connection ends after
/// its response in progress.
///
/// `changed` is handed each change of the state with its reason, for the host's log line
/// (rule 31); the transport writes nothing itself.
///
/// # Errors
///
/// If the listener cannot be bound, or a check stays without an answer.
pub async fn serve(
    proxy: Arc<HsmProxy>,
    listener: Listener,
    health_interval: Duration,
    changed: impl Fn(&Change) + Send + Sync + 'static,
    shutdown: impl Future<Output = ()> + Send,
) -> io::Result<()> {
    let bound = listener.bind().await?;
    let state = Arc::new(HealthState::new(health_interval));
    let changed: Arc<dyn Fn(&Change) + Send + Sync> = Arc::new(changed);
    let mut checks = Checks {
        proxy: Arc::clone(&proxy),
        state: Arc::clone(&state),
        round: health_interval.min(MAX_ROUND),
        running: None,
        stuck: 0,
        changed: Arc::clone(&changed),
    };
    checks.round().await;
    let (stuck_sender, stuck) = tokio::sync::oneshot::channel();
    let watcher = tokio::spawn(async move {
        let mut ticks = tokio::time::interval(health_interval);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticks.tick().await;
        loop {
            ticks.tick().await;
            if let Some(reason) = checks.round().await {
                let _ = stuck_sender.send(reason);
                return;
            }
        }
    });
    let shared = Arc::new(Shared {
        proxy,
        state: Arc::clone(&state),
        in_flight: AtomicUsize::new(0),
    });
    let served = async {
        let (close, closing) = tokio::sync::watch::channel(false);
        let mut connections = tokio::task::JoinSet::new();
        accept_until(&bound, &shared, &closing, &mut connections, shutdown).await;
        if let Some(change) = state.end() {
            (*changed)(&change);
        }
        let drained = async {
            while shared.in_flight.load(Ordering::SeqCst) > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        accept_until(&bound, &shared, &closing, &mut connections, drained).await;
        drop(bound);
        let _ = close.send(true);
        let closed = async { while connections.join_next().await.is_some() {} };
        if tokio::time::timeout(CLOSE_TIMEOUT, closed).await.is_err() {
            connections.abort_all();
        }
    };
    // A request blocked in the module would hold a graceful end forever.
    let served = tokio::select! {
        () = served => Ok(()),
        Ok(reason) = stuck => Err(io::Error::other(reason)),
    };
    watcher.abort();
    served
}

/// The background check: one round per tick, each bounded, never two at once.
struct Checks {
    proxy: Arc<HsmProxy>,
    state: Arc<HealthState>,
    round: Duration,
    /// A check that did not answer within its round and is still running: a token that hangs
    /// is not asked again on top of it.
    running: Option<tokio::task::JoinHandle<Outcome>>,
    /// The rounds in a row the running check has not answered.
    stuck: u32,
    changed: Arc<dyn Fn(&Change) + Send + Sync>,
}

impl Checks {
    /// One round; `Some` with the reason once a check has stayed without an answer for
    /// [`STUCK_ROUNDS`] rounds.
    async fn round(&mut self) -> Option<String> {
        let mut check = self.running.take().unwrap_or_else(|| {
            let proxy = Arc::clone(&self.proxy);
            tokio::task::spawn_blocking(move || proxy.check())
        });
        let outcome = match tokio::time::timeout(self.round, &mut check).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => Outcome {
                serving: false,
                reason: "the check of the token ended without an answer".to_owned(),
            },
            Err(_) => {
                self.running = Some(check);
                self.stuck += 1;
                if self.stuck >= STUCK_ROUNDS {
                    return Some(format!(
                        "the token has not answered one check for {STUCK_ROUNDS} rounds of {:?}: \
                         the call is blocked in the module and cannot be cancelled",
                        self.round
                    ));
                }
                Outcome {
                    serving: false,
                    reason: format!("the token did not answer within {:?}", self.round),
                }
            }
        };
        if self.running.is_none() {
            self.stuck = 0;
        }
        if let Some(change) = self.state.record(outcome, Instant::now()) {
            (self.changed)(&change);
        }
        None
    }
}

/// One request over `io`, and the status and body of its response: what the probe sends,
/// and a client for the tests. `body`, if any, goes as `application/json`.
///
/// # Errors
///
/// If the connection or the exchange fails, or the response is not UTF-8 within
/// [`MAX_BODY_LEN`].
pub async fn call<I>(
    io: I,
    method: Method,
    path: &str,
    body: Option<String>,
) -> io::Result<(u16, String)>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(io::Error::other)?;
    let driver = tokio::spawn(connection);
    let mut request = Request::new(body.clone().unwrap_or_default());
    *request.method_mut() = method;
    *request.uri_mut() = path
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "not a path"))?;
    let headers = request.headers_mut();
    headers.insert(HOST, HeaderValue::from_static("ti-hsm-sidecar"));
    if body.is_some() {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    let answered = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        let status = response.status().as_u16();
        let body = read_body(response.into_body(), MAX_BODY_LEN)
            .await
            .map_err(|refused| io::Error::other(refused.message))?;
        let body = String::from_utf8(body)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8"))?;
        Ok((status, body))
    };
    let answered = answered.await;
    driver.abort();
    answered
}

/// Where the probe finds the sidecar.
pub enum Target {
    /// Its Unix socket.
    Unix(PathBuf),
    /// Its TCP listener in plaintext.
    Plaintext(SocketAddr),
    /// Its TCP listener with its own TLS, and the client's TLS that accepts its certificate
    /// ([`super::tls::pinned_client`]).
    Tls(SocketAddr, Arc<rustls::ClientConfig>),
}

/// The address a client inside the pod reaches a listener on: an unspecified address is
/// reached on loopback.
#[must_use]
pub fn reachable(address: SocketAddr) -> SocketAddr {
    let ip = match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, address.port())
}

/// Asks the sidecar at `target` for `/v1/health`: `Ok(true)` for `SERVING`, `Ok(false)` for
/// an answer that says anything else, which is the sidecar alive but not ready. What
/// `ti-hsm-pkcs11-sidecar health` runs for an exec probe, since a kubelet's HTTP probe does not
/// reach a Unix socket.
///
/// # Errors
///
/// If the sidecar does not answer over HTTP.
pub async fn probe(target: &Target) -> io::Result<bool> {
    let (status, body) = match target {
        Target::Unix(socket) => {
            call(
                UnixStream::connect(socket).await?,
                Method::GET,
                "/v1/health",
                None,
            )
            .await?
        }
        Target::Plaintext(address) => {
            call(
                TcpStream::connect(address).await?,
                Method::GET,
                "/v1/health",
                None,
            )
            .await?
        }
        Target::Tls(address, config) => {
            let tcp = TcpStream::connect(address).await?;
            let name = rustls_pki_types::ServerName::IpAddress(address.ip().into());
            let stream = tokio_rustls::TlsConnector::from(Arc::clone(config))
                .connect(name, tcp)
                .await?;
            call(stream, Method::GET, "/v1/health", None).await?
        }
    };
    let serving = status == 200
        && serde_json::from_str::<serde_json::Value>(&body)
            .is_ok_and(|health| health["status"] == "SERVING");
    Ok(serving)
}

#[cfg(test)]
mod tests;
