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

//! A [`KeyBackend`] on an elder HSM proxy: gematik's `HsmProxyService` (`hsm-proxy.proto`,
//! gemSpec_ZETA A_28829) called over gRPC, as ZETA 1.3 and 2.0 HSM proxies and ngx_pep's
//! `hsm_sim` serve it. The sidecar keeps its own interface, its rules and its keys file; the
//! elder only signs a digest, gives out a public key or certificate, and encrypts and decrypts.
//!
//! A key's label in the keys file is the elder's `key_id`. A call is bounded by a timeout, and
//! the elder's status codes become the backend's kinds of refusal, so that a caller of the
//! sidecar meets the profile's errors whichever backend is behind it.

mod channel;

#[allow(
    clippy::all,
    clippy::pedantic,
    missing_docs,
    unreachable_pub,
    unused_qualifications
)]
mod proto {
    include!("generated/gematik.zetaguard.hsmproxy.v1.rs");
}

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use der::Decode as _;
use proto::hsm_proxy_service_client::HsmProxyServiceClient;
use rustls_pki_types::ServerName;
use spki::SubjectPublicKeyInfoRef;
use tonic::Code;
use tonic::codegen::http::Uri;

use self::channel::{Channel, Dial};
use super::{BackendError, BackendErrorKind, KeyBackend, KeyKind, KeySpec, Sealed};
use crate::transport::tls::upstream_client;

/// The longest part of an elder's message a refusal quotes.
const MAX_MESSAGE: usize = 200;

/// Where the elder HSM proxy is and how it is reached (servers.md rule 29).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Upstream {
    /// `https://host:port`, verified against a CA bundle, with a client certificate for mTLS.
    Tls {
        /// `host:port`.
        authority: String,
        /// The CA bundle, PEM.
        ca: Vec<u8>,
        /// For mTLS: the sidecar's certificate chain and key, PEM.
        client: Option<(Vec<u8>, Vec<u8>)>,
    },
    /// `http://host:port`, in plaintext the operator has accepted.
    Plaintext {
        /// `host:port`.
        authority: String,
    },
}

/// An elder HSM proxy, called over gRPC.
pub struct GrpcBackend {
    runtime: Option<tokio::runtime::Runtime>,
    client: HsmProxyServiceClient<Channel>,
    origin: String,
    timeout: Duration,
    info: String,
}

impl Drop for GrpcBackend {
    fn drop(&mut self) {
        // A runtime dropped where blocking is not allowed panics; this one never waits.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl GrpcBackend {
    /// Reaches the HSM proxy `upstream` and asks its health, each call bounded by `timeout`.
    /// The TLS material is checked at `now` as a listener's is (rule 17).
    ///
    /// # Errors
    ///
    /// [`BackendErrorKind::Input`] for TLS material or an address that does not hold;
    /// [`BackendErrorKind::Unavailable`] for an HSM proxy that does not answer as serving.
    pub fn connect(
        upstream: &Upstream,
        timeout: Duration,
        now: SystemTime,
    ) -> Result<GrpcBackend, BackendError> {
        let input = |message: String| BackendError::new(BackendErrorKind::Input, message);
        let (dial, origin) = match upstream {
            Upstream::Plaintext { authority } => (
                Dial::Plaintext {
                    authority: authority.clone(),
                },
                format!("http://{authority}"),
            ),
            Upstream::Tls {
                authority,
                ca,
                client,
            } => {
                let config = upstream_client(
                    ca,
                    client
                        .as_ref()
                        .map(|(chain, key)| (chain.as_slice(), key.as_slice())),
                    now,
                )
                .map_err(|e| input(format!("the HSM proxy's TLS: {e}")))?;
                let host = host(authority)
                    .ok_or_else(|| input(format!("{authority}: a host and a port")))?;
                let name = ServerName::try_from(host.to_owned())
                    .map_err(|_| input(format!("{host}: not a DNS name or IP address")))?;
                (
                    Dial::Tls {
                        authority: authority.clone(),
                        name,
                        config: Arc::new(config),
                    },
                    format!("https://{authority}"),
                )
            }
        };
        let uri: Uri = origin
            .parse()
            .map_err(|_| input(format!("{origin}: not a URI")))?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("grpc-backend")
            .enable_all()
            .build()
            .map_err(|e| BackendError::new(BackendErrorKind::Failed, e.to_string()))?;
        let mut backend = GrpcBackend {
            runtime: Some(runtime),
            client: HsmProxyServiceClient::with_origin(Channel::new(dial), uri),
            origin,
            timeout,
            info: String::new(),
        };
        let health = backend.health()?;
        backend.info = format!("HSM proxy at {}: {health}", backend.origin);
        Ok(backend)
    }

    /// The elder's `HealthCheck`: its version and what it says of its HSM, when serving.
    fn health(&self) -> Result<String, BackendError> {
        let answer = self.call("HealthCheck", "", |mut client| async move {
            client.health_check(proto::HealthCheckRequest {}).await
        })?;
        if answer.status != proto::health_check_response::ServingStatus::Serving as i32 {
            return Err(BackendError::new(
                BackendErrorKind::Unavailable,
                format!("the HSM proxy at {} is not serving", self.origin),
            ));
        }
        Ok(format!(
            "{} {}",
            clip(&answer.version),
            clip(&answer.hsm_info)
        ))
    }

    /// Runs one call on the backend's runtime and waits for it, at most the timeout, from a
    /// thread where blocking is allowed, as every [`KeyBackend`] method is called.
    fn call<T, F>(
        &self,
        operation: &str,
        label: &str,
        call: impl FnOnce(HsmProxyServiceClient<Channel>) -> F,
    ) -> Result<T, BackendError>
    where
        T: Send + 'static,
        F: Future<Output = Result<tonic::Response<T>, tonic::Status>> + Send + 'static,
    {
        let unavailable =
            |message: String| BackendError::new(BackendErrorKind::Unavailable, message);
        let Some(runtime) = &self.runtime else {
            return Err(unavailable(format!("{operation}: the backend has ended")));
        };
        let (done, answer) = std::sync::mpsc::sync_channel(1);
        let (timeout, future) = (self.timeout, call(self.client.clone()));
        // The timer is made on the runtime: outside it there is no clock to make it with.
        runtime.spawn(async move {
            let _gone = done.send(tokio::time::timeout(timeout, future).await);
        });
        // The task is bounded by the timeout; the margin only covers its scheduling.
        match answer.recv_timeout(self.timeout + Duration::from_secs(1)) {
            Ok(Ok(Ok(response))) => Ok(response.into_inner()),
            Ok(Ok(Err(status))) => Err(refusal(operation, label, &status)),
            Ok(Err(_)) | Err(_) => Err(unavailable(format!(
                "{operation}{}: the HSM proxy at {} did not answer within {} ms",
                of(label),
                self.origin,
                self.timeout.as_millis()
            ))),
        }
    }
}

/// The host of `host:port`, without the brackets of an IPv6 address.
fn host(authority: &str) -> Option<&str> {
    let (host, port) = authority.rsplit_once(':')?;
    port.parse::<u16>().ok()?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    (!host.is_empty()).then_some(host)
}

fn of(label: &str) -> String {
    if label.is_empty() {
        String::new()
    } else {
        format!(" with key {label}")
    }
}

/// At most [`MAX_MESSAGE`] characters of what the elder said, on one line.
fn clip(text: &str) -> String {
    text.chars()
        .take(MAX_MESSAGE)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// The elder's status as the backend's refusal: the kind the profile maps to its errors, and
/// a message naming the operation, the key and the elder's code.
fn refusal(operation: &str, label: &str, status: &tonic::Status) -> BackendError {
    let kind = match status.code() {
        Code::NotFound => BackendErrorKind::Missing,
        Code::InvalidArgument if operation == "Decrypt" => BackendErrorKind::NotAuthentic,
        Code::InvalidArgument | Code::OutOfRange => BackendErrorKind::Input,
        Code::FailedPrecondition => BackendErrorKind::Unfit,
        Code::Unimplemented => BackendErrorKind::Unsupported,
        Code::ResourceExhausted => BackendErrorKind::Busy,
        Code::Unavailable
        | Code::DeadlineExceeded
        | Code::Cancelled
        | Code::Aborted
        | Code::Unknown => BackendErrorKind::Unavailable,
        _ => BackendErrorKind::Failed,
    };
    BackendError::new(
        kind,
        format!(
            "{operation}{}: the HSM proxy answered {:?}: {}",
            of(label),
            status.code(),
            clip(status.message())
        ),
    )
}

impl KeyBackend for GrpcBackend {
    fn describe(&self) -> String {
        self.info.clone()
    }

    /// A signing key is asked for its public key, which must be a point on the key's curve; a
    /// key-encryption key cannot be looked up without using it, and is found by its first use.
    fn open(&self, key: &KeySpec) -> Result<(), BackendError> {
        if key.kind == KeyKind::Aes256Gcm {
            return Ok(());
        }
        let point = self.public_point(&key.label)?;
        let expected = key.kind.field_len().map(|len| 1 + 2 * len);
        if Some(point.len()) != expected || point.first() != Some(&4) {
            return Err(BackendError::new(
                BackendErrorKind::Unfit,
                format!(
                    "key {}: the HSM proxy's public key is not on the curve of {:?}",
                    key.label, key.kind
                ),
            ));
        }
        Ok(())
    }

    fn sign_digest(&self, label: &str, digest: &[u8]) -> Result<Vec<u8>, BackendError> {
        let request = proto::SignRequest {
            key_id: label.to_owned(),
            data: digest.to_vec(),
            algorithm: proto::DigestAlgorithm::None as i32,
        };
        Ok(self
            .call("Sign", label, |mut client| async move {
                client.sign(request).await
            })?
            .signature)
    }

    fn public_point(&self, label: &str) -> Result<Vec<u8>, BackendError> {
        let request = proto::GetPublicKeyRequest {
            key_id: label.to_owned(),
        };
        let answer = self.call("GetPublicKey", label, |mut client| async move {
            client.get_public_key(request).await
        })?;
        SubjectPublicKeyInfoRef::from_der(&answer.public_key_der)
            .map(|spki| spki.subject_public_key.raw_bytes().to_vec())
            .map_err(|_| {
                BackendError::new(
                    BackendErrorKind::Failed,
                    format!("GetPublicKey with key {label}: the HSM proxy's DER does not parse"),
                )
            })
    }

    fn encrypt(
        &self,
        label: &str,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Sealed, BackendError> {
        let request = proto::EncryptRequest {
            key_id: label.to_owned(),
            plaintext: plaintext.to_vec(),
            algorithm: proto::SymmetricEncryptionAlgorithm::Aes256Gcm as i32,
            associated_data: associated_data.to_vec(),
        };
        let answer = self.call("Encrypt", label, |mut client| async move {
            client.encrypt(request).await
        })?;
        Ok(Sealed {
            iv: answer.iv,
            ciphertext: answer.ciphertext,
            tag: answer.tag,
        })
    }

    fn decrypt(
        &self,
        label: &str,
        sealed: &Sealed,
        associated_data: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        let request = proto::DecryptRequest {
            key_id: label.to_owned(),
            ciphertext: sealed.ciphertext.clone(),
            algorithm: proto::SymmetricEncryptionAlgorithm::Aes256Gcm as i32,
            iv: sealed.iv.clone(),
            tag: sealed.tag.clone(),
            associated_data: associated_data.to_vec(),
        };
        Ok(self
            .call("Decrypt", label, |mut client| async move {
                client.decrypt(request).await
            })?
            .plaintext)
    }

    fn certificate(&self, label: &str) -> Result<Option<Vec<u8>>, BackendError> {
        let request = proto::GetCertificateRequest {
            key_id: label.to_owned(),
        };
        let answer = match self.call("GetCertificate", label, |mut client| async move {
            client.get_certificate(request).await
        }) {
            Ok(answer) => answer,
            Err(e) if e.kind == BackendErrorKind::Missing => return Ok(None),
            Err(e) => return Err(e),
        };
        let (kind, der) =
            pem_rfc7468::decode_vec(answer.certificate_pem.as_bytes()).map_err(|_| {
                BackendError::new(
                    BackendErrorKind::Failed,
                    format!("GetCertificate with key {label}: the HSM proxy's PEM does not decode"),
                )
            })?;
        if kind != "CERTIFICATE" {
            return Err(BackendError::new(
                BackendErrorKind::Failed,
                format!("GetCertificate with key {label}: the HSM proxy's PEM is a {kind}"),
            ));
        }
        Ok(Some(der))
    }

    fn check(&self) -> Result<String, BackendError> {
        self.health()
            .map(|health| format!("the HSM proxy answers: {health}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TASK-512 #1: the elder's status codes become the kinds the profile maps to its errors,
    /// and a refusal names the operation, the key and the code, its message clipped to one line.
    #[test]
    fn task_512_1_the_elders_codes_reach_the_caller_as_the_profiles_errors() {
        for (code, operation, kind) in [
            (Code::NotFound, "Sign", BackendErrorKind::Missing),
            (
                Code::InvalidArgument,
                "Decrypt",
                BackendErrorKind::NotAuthentic,
            ),
            (Code::InvalidArgument, "Sign", BackendErrorKind::Input),
            (Code::FailedPrecondition, "Sign", BackendErrorKind::Unfit),
            (Code::Unimplemented, "Sign", BackendErrorKind::Unsupported),
            (Code::ResourceExhausted, "Sign", BackendErrorKind::Busy),
            (Code::Unavailable, "Sign", BackendErrorKind::Unavailable),
            (
                Code::DeadlineExceeded,
                "Sign",
                BackendErrorKind::Unavailable,
            ),
            (Code::PermissionDenied, "Sign", BackendErrorKind::Failed),
            (Code::Internal, "Sign", BackendErrorKind::Failed),
        ] {
            let refused = refusal(operation, "pep-sig", &tonic::Status::new(code, "a\nb"));
            assert_eq!(refused.kind, kind, "{code:?}");
            assert!(
                refused.message.contains(operation)
                    && refused.message.contains("pep-sig")
                    && refused.message.contains(&format!("{code:?}"))
                    && !refused.message.contains('\n'),
                "{}",
                refused.message
            );
        }
        let long = "x".repeat(1000);
        let clipped = refusal("Sign", "k", &tonic::Status::internal(long));
        assert!(clipped.message.len() < 300, "{}", clipped.message.len());
    }

    #[test]
    fn an_upstream_authority_is_a_host_and_a_port() {
        assert_eq!(host("hsm.zeta.svc:50051"), Some("hsm.zeta.svc"));
        assert_eq!(host("[::1]:50051"), Some("::1"));
        assert_eq!(host("10.0.0.1:443"), Some("10.0.0.1"));
        for bad in ["hsm", "hsm:", ":50051", "hsm:http", "hsm:70000"] {
            assert_eq!(host(bad), None, "{bad}");
        }
    }
}
