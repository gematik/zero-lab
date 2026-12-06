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

//! The transport against keys in memory, over its Unix socket: the rules of
//! `docs/http-profile.md` and of servers.md rule 31. mTLS (HP-9) is tested with certificates
//! in `tests/tls_listener.rs`.

use std::path::PathBuf;
use std::sync::Mutex;

use base64ct::{Base64, Encoding as _};
use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use serde_json::{Value, json};
use sha2::Digest as _;
use tokio::sync::oneshot;

use super::*;
use crate::backend::BackendErrorKind;
use crate::backend::memory::{Gate, MemoryBackend};
use crate::service::tests::{all, backend};

const INTERVAL: Duration = Duration::from_millis(50);
/// What `ti-hsm-pkcs11-sidecar health` gives a probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

struct Running {
    socket: PathBuf,
    changes: Arc<Mutex<Vec<Change>>>,
    failing: Arc<Mutex<Option<BackendErrorKind>>>,
    checking: Arc<Gate>,
    signing: Arc<Gate>,
    stop: Option<oneshot::Sender<()>>,
    served: tokio::task::JoinHandle<io::Result<()>>,
}

fn socket(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("hsm-sidecar-{name}-{}.sock", std::process::id()))
}

async fn start(name: &str) -> Running {
    let store = MemoryBackend { ..backend() };
    let failing = Arc::clone(&store.failing);
    let checking = Arc::clone(&store.checking);
    let signing = Arc::clone(&store.signing);
    let proxy = Arc::new(HsmProxy::start(store, &all()).unwrap());
    let socket = socket(name);
    let changes = Arc::new(Mutex::new(Vec::new()));
    let (stop, stopped) = oneshot::channel();
    let served = tokio::spawn(serve(
        proxy,
        Listener::Unix(socket.clone()),
        INTERVAL,
        {
            let changes = Arc::clone(&changes);
            move |change: &Change| changes.lock().unwrap().push(change.clone())
        },
        async move {
            let _ = stopped.await;
        },
    ));
    let running = Running {
        socket,
        changes,
        failing,
        checking,
        signing,
        stop: Some(stop),
        served,
    };
    for _ in 0..100 {
        if running.socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    running.until(true).await;
    running
}

impl Running {
    /// What `ti-hsm-pkcs11-sidecar health` reads: `Ok(serving)` when the socket answers at
    /// all, each answer within the probe's timeout.
    async fn probe(&self) -> io::Result<bool> {
        tokio::time::timeout(PROBE_TIMEOUT, probe(&Target::Unix(self.socket.clone())))
            .await
            .unwrap_or_else(|_| panic!("no answer within {PROBE_TIMEOUT:?}"))
    }

    /// Probes until the sidecar reports `serving`, at most for 40 intervals, each probe
    /// answering.
    async fn until(&self, serving: bool) {
        for _ in 0..40 {
            if self.probe().await.expect("the socket answers") == serving {
                return;
            }
            tokio::time::sleep(INTERVAL).await;
        }
        panic!("the sidecar never reported serving = {serving}");
    }

    /// One request, its status and its body as JSON.
    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (u16, Value) {
        let stream = UnixStream::connect(&self.socket).await.unwrap();
        let (status, body) = call(stream, method, path, body.map(|body| body.to_string()))
            .await
            .unwrap();
        (status, serde_json::from_str(&body).unwrap())
    }

    /// A request of raw bytes, and the raw response up to where the server closed.
    async fn raw(&self, request: &[u8]) -> String {
        use std::io::{Read as _, Write as _};
        let (socket, request) = (self.socket.clone(), request.to_vec());
        // A plain socket on the blocking pool: tokio is built without its io-util.
        tokio::task::spawn_blocking(move || {
            let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
            stream.set_read_timeout(Some(PROBE_TIMEOUT)).unwrap();
            // A server that refuses at the head closes while the rest is still being written;
            // what it answered is read below all the same.
            let _ = stream.write_all(&request);
            let mut response = Vec::new();
            let _ = stream.read_to_end(&mut response);
            String::from_utf8_lossy(&response).into_owned()
        })
        .await
        .unwrap()
    }

    fn changes(&self) -> Vec<(Option<bool>, bool)> {
        self.changes
            .lock()
            .unwrap()
            .iter()
            .map(|change| (change.from, change.to))
            .collect()
    }

    async fn stop(mut self) -> Vec<Change> {
        let _ = self.stop.take().unwrap().send(());
        tokio::time::timeout(PROBE_TIMEOUT, self.served)
            .await
            .expect("the sidecar ends")
            .unwrap()
            .unwrap();
        self.changes.lock().unwrap().clone()
    }
}

/// The code of a refusal and its HTTP status, which must be the one the code maps to.
fn refused(answer: &(u16, Value)) -> u64 {
    let code = answer.1["code"].as_u64().expect("a google.rpc.Status");
    assert!(answer.1["message"].is_string(), "{}", answer.1);
    code
}

/// servers.md rule 31, TASK-426 #4, TASK-405: with the store away the sidecar turns not
/// ready and stays alive (its socket answers), and ready again once the store is back;
/// each change is handed to the host with the store's reason.
#[tokio::test(flavor = "multi_thread")]
async fn servers_rule_31_a_store_away_is_not_ready_and_alive() {
    let running = start("away").await;
    *running.failing.lock().unwrap() = Some(BackendErrorKind::Unavailable);
    running.until(false).await;
    *running.failing.lock().unwrap() = None;
    running.until(true).await;
    assert_eq!(
        running.changes(),
        [(None, true), (Some(true), false), (Some(false), true)]
    );
    let changes = running.stop().await;
    assert_eq!(changes[1].reason, "failing");
}

/// servers.md rule 31, TASK-426 #4: every session busy is the store answering others; the
/// sidecar stays ready.
#[tokio::test(flavor = "multi_thread")]
async fn servers_rule_31_every_session_busy_is_ready() {
    let running = start("busy").await;
    *running.failing.lock().unwrap() = Some(BackendErrorKind::Busy);
    for _ in 0..10 {
        assert!(running.probe().await.unwrap());
        tokio::time::sleep(INTERVAL).await;
    }
    assert_eq!(running.changes(), [(None, true)]);
    running.stop().await;
}

/// servers.md rule 31, TASK-426 #1: while the store hangs every probe answers within its
/// timeout, and the sidecar turns not ready once a check found no answer within its round; a
/// hanging check is not started again on top of itself, and when the store answers again the
/// sidecar is ready again.
#[tokio::test(flavor = "multi_thread")]
async fn task_426_1_a_probe_answers_within_its_timeout_while_the_store_hangs() {
    let running = start("hangs").await;
    running.checking.close();
    running.until(false).await;
    let reason = running.changes.lock().unwrap()[1].reason.clone();
    assert!(reason.contains("did not answer within"), "{reason}");
    running.checking.open();
    running.until(true).await;
    assert_eq!(
        running.changes(),
        [(None, true), (Some(true), false), (Some(false), true)]
    );
    running.stop().await;
}

/// TASK-492: a check that stays without an answer for three rounds ends the sidecar with the
/// reason, without waiting for the blocked call, so the platform starts it again.
#[tokio::test(flavor = "multi_thread")]
async fn task_492_a_check_blocked_for_three_rounds_ends_the_sidecar() {
    let running = start("stuck").await;
    running.checking.close();
    let served = tokio::time::timeout(INTERVAL * 20 + MAX_ROUND, running.served)
        .await
        .expect("the sidecar ends")
        .unwrap();
    running.checking.open();
    let reason = served.expect_err("ends with an error").to_string();
    assert!(
        reason.contains("has not answered one check for 3 rounds"),
        "{reason}"
    );
}

/// HP-8, TASK-426 #3: `/v1/health` reads the kept state: it answers at once while the store
/// hangs, with HealthCheckResponse's status by name, the version and the store's
/// description.
#[tokio::test(flavor = "multi_thread")]
async fn hp_8_health_answers_from_the_kept_state() {
    let running = start("kept").await;
    running.checking.close();
    let (status, health) = tokio::time::timeout(
        Duration::from_millis(500),
        running.call(Method::GET, "/v1/health", None),
    )
    .await
    .expect("answered without asking the store");
    assert_eq!(status, 200);
    assert_eq!(
        health,
        json!({"status": "SERVING", "version": env!("CARGO_PKG_VERSION"), "hsmInfo": "memory, for tests"})
    );
    running.until(false).await;
    let (status, health) = running.call(Method::GET, "/v1/health", None).await;
    assert_eq!((status, &health["status"]), (200, &json!("NOT_SERVING")));
    running.checking.open();
    running.stop().await;
}

/// HP-10, TASK-426 #2: once the sidecar is ending, the listener still answers: `/v1/health`
/// says NOT_SERVING (alive, not ready), a new operation is UNAVAILABLE, the operation in
/// flight is answered, and only then does the sidecar end; the host is told the change.
#[tokio::test(flavor = "multi_thread")]
async fn hp_10_while_ending_the_sidecar_answers_and_takes_no_new_operation() {
    let mut running = start("ending").await;
    running.signing.close();
    let socket = running.socket.clone();
    let sign = json!({"keyId": "sig-p256", "data": Base64::encode_string(&[1; 32])});
    let in_flight = {
        let sign = sign.clone();
        tokio::spawn(async move {
            let stream = UnixStream::connect(&socket).await.unwrap();
            call(stream, Method::POST, "/v1/sign", Some(sign.to_string())).await
        })
    };
    // The call reaches the store, where it hangs.
    tokio::time::sleep(INTERVAL * 4).await;
    let _ = running.stop.take().unwrap().send(());
    tokio::time::sleep(INTERVAL * 2).await;
    assert!(
        !running.served.is_finished(),
        "the call in flight is drained"
    );
    assert!(!running.probe().await.expect("alive while ending"));
    let new = running.call(Method::POST, "/v1/sign", Some(sign)).await;
    assert_eq!((new.0, refused(&new)), (503, 14), "{}", new.1);
    running.signing.open();
    let (status, _) = in_flight.await.unwrap().unwrap();
    assert_eq!(status, 200, "the call in flight is answered");
    tokio::time::timeout(PROBE_TIMEOUT, running.served)
        .await
        .expect("the sidecar ends")
        .unwrap()
        .unwrap();
    let changes = running.changes.lock().unwrap().clone();
    let last = changes.last().unwrap();
    assert_eq!((last.from, last.to), (Some(true), false));
    assert_eq!(last.reason, "the sidecar is ending");
}

/// HP-1: the six operations are the method and path pairs of the annotations; any other pair
/// is NOT_FOUND.
#[tokio::test(flavor = "multi_thread")]
async fn hp_1_only_the_six_operations_of_the_annotations_are_served() {
    let running = start("routes").await;
    for (method, path) in [
        (Method::GET, "/v1/sign"),
        (Method::PUT, "/v1/encrypt"),
        (Method::POST, "/v1/health"),
        (Method::POST, "/v1/keys/sig-p256"),
        (Method::DELETE, "/v1/keys/sig-p256"),
        (Method::GET, "/v1/keys/sig-p256/x"),
        (Method::GET, "/v1/keys"),
        (Method::GET, "/v2/health"),
        (Method::GET, "/"),
        (
            Method::GET,
            "/gematik.zetaguard.hsmproxy.v1.HsmProxyService/HealthCheck",
        ),
    ] {
        let answer = running.call(method.clone(), path, None).await;
        assert_eq!((answer.0, refused(&answer)), (404, 5), "{method} {path}");
    }
    for path in ["/v1/keys/sig-p256", "/v1/health"] {
        assert_eq!(running.call(Method::GET, path, None).await.0, 200, "{path}");
    }
    running.stop().await;
}

/// HP-2: Sign, GetPublicKey, Encrypt and Decrypt in proto3's JSON mapping: names in either
/// form, bytes in base64, enums by name or number; the signature verifies against the key
/// GetPublicKey returns, and what Encrypt sealed Decrypt opens.
#[tokio::test(flavor = "multi_thread")]
async fn hp_2_the_operations_speak_proto3_json() {
    let running = start("json").await;
    let message = b"signed over HTTP";
    let (status, signed) = running
        .call(
            Method::POST,
            "/v1/sign",
            Some(json!({"key_id": "sig-p256", "data": Base64::encode_string(message), "algorithm": "SHA256"})),
        )
        .await;
    assert_eq!(status, 200, "{signed}");
    assert_eq!(signed["keyId"], "sig-p256");
    let signature = Base64::decode_vec(signed["signature"].as_str().unwrap()).unwrap();
    let (_, key) = running.call(Method::GET, "/v1/keys/sig-p256", None).await;
    let der = Base64::decode_vec(key["publicKeyDer"].as_str().unwrap()).unwrap();
    let point = &der[der.len() - 65..];
    let verified = p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
        .unwrap()
        .verify_prehash(
            &sha2::Sha256::digest(message),
            &p256::ecdsa::Signature::from_slice(&signature).unwrap(),
        );
    assert!(verified.is_ok());
    assert!(key["publicKeyPem"].as_str().unwrap().contains("PUBLIC KEY"));
    assert!(
        key["jwkJson"]
            .as_str()
            .unwrap()
            .contains(r#""crv":"P-256""#)
    );
    let (status, sealed) = running
        .call(
            Method::POST,
            "/v1/encrypt",
            Some(json!({"keyId": "kek", "plaintext": "AQID", "algorithm": 1, "associatedData": "cm93"})),
        )
        .await;
    assert_eq!(status, 200, "{sealed}");
    let mut opened = sealed.clone();
    opened["keyId"] = json!("kek");
    opened["algorithm"] = json!("AES_256_GCM");
    opened["associated_data"] = json!("cm93");
    let (status, plain) = running
        .call(Method::POST, "/v1/decrypt", Some(opened))
        .await;
    assert_eq!((status, plain), (200, json!({"plaintext": "AQID"})));
    running.stop().await;
}

/// HP-3: an unknown field in a body is refused with INVALID_ARGUMENT before the store sees
/// the request.
#[tokio::test(flavor = "multi_thread")]
async fn hp_3_an_unknown_field_is_refused() {
    let running = start("unknown").await;
    running.signing.close();
    let answer = tokio::time::timeout(
        Duration::from_millis(500),
        running.call(
            Method::POST,
            "/v1/sign",
            Some(json!({"keyId": "sig-p256", "data": "AA==", "hash": "SHA256"})),
        ),
    )
    .await
    .expect("refused without asking the store");
    assert_eq!((answer.0, refused(&answer)), (400, 3));
    running.signing.open();
    running.stop().await;
}

/// HP-4, A_28820: what the core refuses comes back as a google.rpc.Status with its code and
/// the HTTP status the code maps to: an unknown key, a key of the other use, a digest of
/// another length, an algorithm left UNSPECIFIED or not defined, a key without a
/// certificate.
#[tokio::test(flavor = "multi_thread")]
async fn hp_4_a_refusal_is_its_code_and_the_mapped_http_status() {
    let running = start("refusals").await;
    let digest = Base64::encode_string(&[0; 32]);
    for (path, body, expected) in [
        (
            "/v1/sign",
            json!({"keyId": "no-such-key", "data": digest}),
            (404, 5),
        ),
        (
            "/v1/sign",
            json!({"keyId": "kek", "data": digest}),
            (400, 9),
        ),
        (
            "/v1/sign",
            json!({"keyId": "sig-p256", "data": "AA=="}),
            (400, 3),
        ),
        (
            "/v1/sign",
            json!({"keyId": "sig-p256", "data": digest, "algorithm": 99}),
            (400, 3),
        ),
        (
            "/v1/encrypt",
            json!({"keyId": "kek", "plaintext": "AA=="}),
            (400, 3),
        ),
        (
            "/v1/encrypt",
            json!({"keyId": "kek", "plaintext": "AA==", "algorithm": 7}),
            (400, 3),
        ),
        (
            "/v1/encrypt",
            json!({"keyId": "sig-p256", "plaintext": "AA==", "algorithm": 1}),
            (400, 9),
        ),
    ] {
        let answer = running.call(Method::POST, path, Some(body.clone())).await;
        assert_eq!((answer.0, refused(&answer)), expected, "{body}");
    }
    let answer = running.call(Method::GET, "/v1/certs/sig-p256", None).await;
    assert_eq!((answer.0, refused(&answer)), (404, 5));
    running.stop().await;
}

/// HP-5: a key_id in the path that needs escaping is refused with INVALID_ARGUMENT, never
/// decoded and looked up.
#[tokio::test(flavor = "multi_thread")]
async fn hp_5_a_key_id_in_the_path_is_unreserved_characters() {
    let running = start("key-id").await;
    for path in [
        "/v1/keys/sig%2Dp256",
        "/v1/keys/a%2Fb",
        "/v1/certs/a%20b",
        "/v1/keys/",
    ] {
        let answer = running.call(Method::GET, path, None).await;
        assert_eq!((answer.0, refused(&answer)), (400, 3), "{path}");
    }
    running.stop().await;
}

/// HP-6: a body comes as application/json, at most with charset=utf-8; no query parameters;
/// no body where the operation has none; every answer is application/json and not to be
/// cached.
#[tokio::test(flavor = "multi_thread")]
async fn hp_6_content_type_queries_and_bodies() {
    let running = start("content").await;
    let body = r#"{"keyId":"kek","plaintext":"AA==","algorithm":1}"#;
    let post = |content_type: &str| {
        format!(
            "POST /v1/encrypt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{content_type}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    for content_type in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json; charset=latin1\r\n",
        "Content-Type: application/jsonx\r\n",
    ] {
        let response = running.raw(post(content_type).as_bytes()).await;
        assert!(
            response.starts_with("HTTP/1.1 400"),
            "{content_type:?}: {response}"
        );
        assert!(response.contains(r#""code":3"#), "{response}");
    }
    for content_type in [
        "Content-Type: application/json\r\n",
        "Content-Type: Application/JSON; Charset=\"UTF-8\"\r\n",
    ] {
        let response = running.raw(post(content_type).as_bytes()).await;
        assert!(
            response.starts_with("HTTP/1.1 200"),
            "{content_type:?}: {response}"
        );
        let head = response.to_ascii_lowercase();
        assert!(
            head.contains("content-type: application/json"),
            "{response}"
        );
        assert!(head.contains("cache-control: no-store"), "{response}");
    }
    let answer = running
        .call(Method::GET, "/v1/health?verbose=1", None)
        .await;
    assert_eq!((answer.0, refused(&answer)), (400, 3));
    let with_body = running
        .raw(b"GET /v1/keys/sig-p256 HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}")
        .await;
    assert!(with_body.starts_with("HTTP/1.1 400"), "{with_body}");
    running.stop().await;
}

/// HP-7: a body over MAX_BODY_LEN is RESOURCE_EXHAUSTED; a head over 16 KiB is not read; an
/// input over MAX_DATA_LEN within the body is the core's INVALID_ARGUMENT.
#[tokio::test(flavor = "multi_thread")]
async fn hp_7_bodies_and_heads_are_bounded() {
    let running = start("limits").await;
    let large = json!({"keyId": "kek", "plaintext": "A".repeat(MAX_BODY_LEN), "algorithm": 1});
    let answer = running.call(Method::POST, "/v1/encrypt", Some(large)).await;
    assert_eq!((answer.0, refused(&answer)), (429, 8));
    let input = json!({
        "keyId": "kek",
        "plaintext": Base64::encode_string(&vec![0; MAX_DATA_LEN + 1]),
        "associatedData": Base64::encode_string(&vec![0; MAX_DATA_LEN]),
        "algorithm": 1,
    });
    assert!(input.to_string().len() < MAX_BODY_LEN);
    let answer = running.call(Method::POST, "/v1/encrypt", Some(input)).await;
    assert_eq!((answer.0, refused(&answer)), (400, 3));
    let head = format!(
        "GET /v1/health HTTP/1.1\r\nHost: x\r\nX-Padding: {}\r\n\r\n",
        "a".repeat(MAX_HEAD_LEN)
    );
    let response = running.raw(head.as_bytes()).await;
    assert!(response.starts_with("HTTP/1.1 431"), "{response}");
    running.stop().await;
}
