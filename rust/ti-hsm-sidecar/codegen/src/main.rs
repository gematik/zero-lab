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

//! Writes the messages of `hsm-proxy.proto` and a client without transport into the directory
//! given: the gRPC side of ti-hsm-proxy-sidecar (TASK-512), which calls an HSM proxy of the
//! interface, committed in `src/backend/grpc/generated` and compared by
//! `just hsm-sidecar-codegen-check`. ti-hsm-pkcs11-sidecar compiles none of it.
//! The google protos it imports are compiled to resolve the file, but not written: no
//! message of the HSM proxy uses their types, only its HTTP annotations.

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1).map(PathBuf::from);
    let (Some(out), None) = (args.next(), args.next()) else {
        eprintln!("usage: ti-hsm-sidecar-codegen <directory>");
        return ExitCode::FAILURE;
    };
    let proto = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../proto");
    let mut fds = match protox::compile(
        [proto.join("gematik/zetaguard/hsmproxy/v1/hsm-proxy.proto")],
        [&proto],
    ) {
        Ok(fds) => fds,
        Err(e) => {
            eprintln!("{e:?}");
            return ExitCode::FAILURE;
        }
    };
    fds.file
        .retain(|f| f.package() == "gematik.zetaguard.hsmproxy.v1");
    let generated = tonic_prost_build::configure()
        .build_server(false)
        .build_client(true)
        .build_transport(false)
        .emit_rerun_if_changed(false)
        .out_dir(&out)
        .compile_fds(fds);
    if let Err(e) = generated {
        eprintln!("{}: {e}", out.display());
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
