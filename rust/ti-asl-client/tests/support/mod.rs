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

//! The test's server and its PKI, and the client driven against them the way a host drives
//! it, without a network (doc-9 R4).

#![allow(dead_code, reason = "each test binary uses a part of the helpers")]

pub mod pki;
pub mod server;

use std::sync::Arc;

use ti_asl_client::handshake::{self, AwaitingKeys, Config};
use ti_asl_client::verify::{Trust, Verification};
use ti_asl_client::{Error, Session, Tier, Timestamp};
use ti_pki::{Certificate, TrustConfig, TrustStore};

use server::{Channel, Server};

/// Trust in the server's root, for a server with `role`.
pub fn trust(server: &Server, role: const_oid::ObjectIdentifier) -> Trust {
    trust_with(server, role, |_| {})
}

/// Trust in the server's root, with `edit` applied to its configuration.
pub fn trust_with(
    server: &Server,
    role: const_oid::ObjectIdentifier,
    edit: impl FnOnce(&mut TrustConfig),
) -> Trust {
    let root = Certificate::from_der(&server.pki.root.der).unwrap();
    let mut config = TrustConfig::for_anchor(server.pki.root.der.clone());
    edit(&mut config);
    Trust::new(config, Arc::new(TrustStore::new([root])), role)
}

/// Enforce, with trust in the server's root and the ZETA Guard's role.
pub fn enforce(server: &Server) -> Config {
    Config {
        tier: Tier::NonProd,
        verification: Verification::Enforce(trust(server, pki::ROLE_ZETA_GUARD)),
    }
}

pub fn now() -> Timestamp {
    Timestamp(pki::now())
}

/// Messages 1 and 2: the client waiting for the CertData, and the server's state.
pub fn to_keys(
    server: &Server,
    config: Config,
    edit: impl FnOnce(&mut server::V),
) -> Result<(AwaitingKeys, server::Handshake), Error> {
    let (client, m1) = handshake::start(config)?;
    let (m2, state) = server.answer_m1_with(&m1, edit);
    let client = client.receive_m2(Some(&server.cid), &m2)?;
    Ok((client, state))
}

/// The whole handshake, the host fetching the CertData from `server` at the path the
/// client names.
pub fn connect(server: &Server, config: Config) -> Result<(Session, Channel), Error> {
    let (client, state) = to_keys(server, config, |_| {})?;
    let cert_data = client.cert_data_path().map(|path| {
        assert_eq!(path, server.cert_data_path());
        server.cert_data()
    });
    let (client, m3) = client.finish_keys(cert_data.as_deref(), now())?;
    let (m4, channel) = state.answer_m3(server, &m3).unwrap();
    Ok((client.receive_m4(&m4)?, channel))
}
