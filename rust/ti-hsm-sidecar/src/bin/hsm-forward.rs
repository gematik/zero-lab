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

//! `hsm-forward`, for development and tests only: carries the test HSM's p11-kit socket across
//! the network (TASK-482), in plaintext, since p11-kit has no TCP transport and its RPC
//! authenticates nobody. servers.md rule 29 allows plaintext inside the cluster only where the
//! deployment protects the connection and the operator says so: without
//! `TEST_HSM_PLAINTEXT_ACCEPTED=true` it does not start. Test keys only, never production.
//!
//! - `hsm-forward serve`: TCP port `TEST_HSM_LISTEN_PORT` to the HSM's socket `/run/p11-kit/hsm.sock`.
//! - `hsm-forward connect`: the socket `/run/p11-kit/hsm.sock` in a sidecar's pod to
//!   `TEST_HSM_ADDRESS` (host:port).
//!
//! Each direction of a connection is copied by a thread of its own, so a read that waits on one
//! side never holds up the other (TASK-491: socat's single loop did, and lost requests). A TCP
//! leg that does not connect within `CONNECT_TIMEOUT` closes the client's connection, so the
//! client fails and retries instead of waiting on a Service that has no endpoint yet.

use std::io;
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs as _};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::ExitCode;
use std::time::Duration;

use ti_hsm_sidecar::log;

const SOCKET: &str = "/run/p11-kit/hsm.sock";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn main() -> ExitCode {
    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode != "serve" && mode != "connect" {
        eprintln!("usage: hsm-forward serve|connect");
        return ExitCode::from(2);
    }
    match run(&mode) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error("hsm-forward stopped", &[("error", e.into())]);
            ExitCode::FAILURE
        }
    }
}

fn var(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn run(mode: &str) -> Result<(), String> {
    if std::env::var("TEST_HSM_PLAINTEXT_ACCEPTED").as_deref() != Ok("true") {
        return Err(
            "plaintext refused; set TEST_HSM_PLAINTEXT_ACCEPTED=true once the deployment \
                    protects the connection (servers.md rule 29)"
                .into(),
        );
    }
    if mode == "serve" {
        let port = var("TEST_HSM_LISTEN_PORT")?;
        let listener = TcpListener::bind(format!("0.0.0.0:{port}"))
            .map_err(|e| format!("listen on :{port}: {e}"))?;
        log::info(
            "plaintext accepted by the operator",
            &[
                ("from", format!("tcp :{port}").into()),
                ("to", SOCKET.into()),
            ],
        );
        for conn in listener.incoming() {
            let Ok(tcp) = conn else { continue };
            let _ = tcp.set_nodelay(true);
            std::thread::spawn(move || forward(stream(tcp), || UnixStream::connect(SOCKET)));
        }
    } else {
        let address = var("TEST_HSM_ADDRESS")?;
        match std::fs::remove_file(SOCKET) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(format!("{SOCKET}: {e}")),
            _ => {}
        }
        let listener =
            UnixListener::bind(SOCKET).map_err(|e| format!("listen on {SOCKET}: {e}"))?;
        std::fs::set_permissions(SOCKET, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("{SOCKET}: {e}"))?;
        log::info(
            "plaintext accepted by the operator",
            &[
                ("from", SOCKET.into()),
                ("to", format!("tcp {address}").into()),
            ],
        );
        for conn in listener.incoming() {
            let Ok(unix) = conn else { continue };
            let address = address.clone();
            std::thread::spawn(move || forward(unix, || connect(&address)));
        }
    }
    Ok(())
}

/// The TCP connection as a `UnixStream`: read, write, shutdown and clone are the same socket
/// calls on either, so both legs share one type.
fn stream(tcp: TcpStream) -> UnixStream {
    UnixStream::from(OwnedFd::from(tcp))
}

fn connect(address: &str) -> io::Result<UnixStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address");
    for addr in address.to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                return Ok(stream(tcp));
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn forward(client: UnixStream, open: impl FnOnce() -> io::Result<UnixStream>) {
    let far = match open() {
        Ok(far) => far,
        Err(e) => {
            log::warn(
                "connection closed: the far side did not connect",
                &[("error", e.to_string().into())],
            );
            return;
        }
    };
    let (Ok(client_out), Ok(far_in)) = (client.try_clone(), far.try_clone()) else {
        return;
    };
    std::thread::spawn(move || copy(client, far_in));
    copy(far, client_out);
}

/// Copies until the source ends, then passes the end on, so each side sees the other close.
fn copy(mut from: UnixStream, mut to: UnixStream) {
    let _ = io::copy(&mut from, &mut to);
    let _ = to.shutdown(Shutdown::Write);
}
