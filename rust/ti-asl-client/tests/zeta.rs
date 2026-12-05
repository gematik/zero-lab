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

//! Against a live ZETA/ASL server: the zeta-authserver, or ngx_pep with libasl. The test is
//! ignored and runs through `just asl-zeta`; run without its variable it fails, so a
//! skipped run never looks like a passed one.
//!
//! - `TI_TEST_ASL_URL`: the server's base URL, `https://…` (verified under the `web` TLS
//!   profile) or `http://…` for a server on the test's own machine. The handshake posts to
//!   `<base>/ASL`.
//! - `TI_TEST_ASL_PATH`: the path of the request sent through the channel, `/` if unset.
//! - `TI_TEST_ASL_PU=1`: the server is a production one; otherwise records say nonPU and
//!   carry the tracing header (A_26942).
//!
//! The server's keys are checked under warn without trust material: the protocol is what
//! is proven here, the checks of A_26938 are the offline suite's. The report is printed.
//!
//! `TI_TEST_ASL_URL=http://localhost:8080 just asl-zeta`

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ti_asl_client::handshake::{self, CID_HEADER, CONTENT_TYPE_CBOR, Config};
use ti_asl_client::messages::peer_error;
use ti_asl_client::verify::Verification;
use ti_asl_client::{CONTENT_TYPE_RECORD, Error, TRACING_HEADER, Tier, Timestamp, inner};
use ti_client::net::Net;
use ureq::Agent;

/// The thin host adapter: posts and gets the bytes, hands them to the core, decides nothing.
struct Host {
    agent: Agent,
    base: String,
}

struct Answer {
    status: u16,
    cid: Option<String>,
    body: Vec<u8>,
}

impl Host {
    fn new(base: &str) -> Host {
        let net = Net {
            insecure: false,
            cacert: Vec::new(),
            capath: None,
            proxy: None,
            noproxy: None,
            connect_timeout: Duration::from_secs(10),
            max_time: Duration::from_secs(30),
            retry: 0,
            user_agent: "ti-asl-client-test".into(),
        };
        let agent = if base.starts_with("https://") {
            ti_client::http::idp_agent(&net).unwrap()
        } else {
            ti_client::net::builder(&net, "http")
                .unwrap()
                .build()
                .new_agent()
        };
        Host {
            agent,
            base: base.trim_end_matches('/').to_owned(),
        }
    }

    fn read(mut response: ureq::http::Response<ureq::Body>) -> Answer {
        Answer {
            status: response.status().as_u16(),
            cid: response
                .headers()
                .get(CID_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            body: response.body_mut().read_to_vec().unwrap(),
        }
    }

    fn post(
        &self,
        path: &str,
        content_type: &str,
        extra: Option<(&str, &str)>,
        body: &[u8],
    ) -> Answer {
        let mut request = self
            .agent
            .post(format!("{}{path}", self.base))
            .header("Content-Type", content_type);
        if let Some((name, value)) = extra {
            request = request.header(name, value);
        }
        Host::read(request.send(body).unwrap())
    }

    fn get(&self, path: &str) -> Answer {
        Host::read(
            self.agent
                .get(format!("{}{path}", self.base))
                .call()
                .unwrap(),
        )
    }
}

fn ok(answer: Answer) -> Result<Answer, Error> {
    if answer.status == 200 {
        Ok(answer)
    } else {
        Err(peer_error(answer.status, &answer.body))
    }
}

fn now() -> Timestamp {
    Timestamp(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
}

/// A_26932 to A_26941, A_26927 to A_26931: a handshake with the live server and one request
/// through the channel, whose response opens and is HTTP/1.1.
#[test]
#[ignore = "needs TI_TEST_ASL_URL: just asl-zeta"]
fn a_26937_a_handshake_and_a_request_against_a_live_server() {
    let base = std::env::var("TI_TEST_ASL_URL").expect("TI_TEST_ASL_URL names the server");
    let path = std::env::var("TI_TEST_ASL_PATH").unwrap_or_else(|_| "/".into());
    let tier = if std::env::var("TI_TEST_ASL_PU").as_deref() == Ok("1") {
        Tier::Prod
    } else {
        Tier::NonProd
    };
    let host = Host::new(&base);
    let config = Config {
        tier,
        verification: Verification::Warn(None),
    };

    let (client, m1) = handshake::start(config).unwrap();
    let answer = ok(host.post(handshake::PATH, CONTENT_TYPE_CBOR, None, &m1)).unwrap();
    let client = client
        .receive_m2(answer.cid.as_deref(), &answer.body)
        .unwrap();
    let cert_data = client
        .cert_data_path()
        .map(|path| host.get(&path))
        .filter(|answer| answer.status == 200)
        .map(|answer| answer.body);
    let (client, m3) = client.finish_keys(cert_data.as_deref(), now()).unwrap();
    println!("{:#?}", client.key_report());
    let answer = ok(host.post(client.cid(), CONTENT_TYPE_CBOR, None, &m3)).unwrap();
    let session = client.receive_m4(&answer.body).unwrap();

    let url = base
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let authority = url.split('/').next().unwrap();
    let request = inner::request("GET", &path, authority, &[], b"").unwrap();
    let sealed = session.seal(&request).unwrap();
    let tracing = session.tracing_header();
    let answer = ok(host.post(
        session.cid(),
        CONTENT_TYPE_RECORD,
        tracing
            .as_deref()
            .map(|value| (TRACING_HEADER, value.as_str())),
        &sealed.record,
    ))
    .unwrap();
    let response = session.open(sealed.pending, &answer.body).unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 "),
        "{:?}",
        String::from_utf8_lossy(&response[..response.len().min(64)])
    );
    println!(
        "{}",
        String::from_utf8_lossy(&response[..response.len().min(200)])
    );
}
