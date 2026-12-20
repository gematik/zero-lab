# The production image of ti-hsm-pkcs11-sidecar (TASK-389, TASK-398), named as the crate. Build
# from rust/, the workspace:
#
#   docker build -f ti-hsm-sidecar/Dockerfile -t ti-hsm-sidecar .
#
# The dynamically linked binary on distroless with the C runtime, the one exception to
# servers.md rule 4, because a PKCS#11 module is loaded with dlopen. It holds no module and has
# neither the simulator nor the conformance probes (rule 17): the vendor's module is mounted
# read-only and named by HSM_SIDECAR_PKCS11_MODULE_PATH and HSM_SIDECAR_PKCS11_MODULE_SHA256
# (rule 7). For development and tests the same image connects to the test HSM (test-hsm/).

FROM rust:1.99-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07 AS build
WORKDIR /src
COPY . ./
RUN cargo build --release --locked -p ti-hsm-sidecar --bin ti-hsm-pkcs11-sidecar \
 && ti-hsm-sidecar/licenses.sh /out/licenses --target "$(rustc -vV | sed -n 's/^host: //p')"
RUN mkdir -p /out/run/ti-hsm-pkcs11-sidecar

# distroless/cc: glibc, libgcc and libstdc++, no shell, user 65532.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2
# Not root; the platform may assign any UID (OpenShift does), always with group 0.
USER 65532:0
# distroless's nonroot works in /home/nonroot, mode 700 and the user 65532's: another UID could
# not start there.
WORKDIR /
COPY --from=build /src/target/release/ti-hsm-pkcs11-sidecar /ti-hsm-pkcs11-sidecar
# The licence texts of the binary; those of the base's packages are in /usr/share/doc.
COPY --from=build /out/licenses /usr/share/licenses
# The socket's directory, the group 0's: a volume mounted there that is still empty takes it
# over, so the sidecar may bind its socket under any UID without a pod setting a group.
COPY --from=build --chown=65532:0 --chmod=0775 /out/run/ti-hsm-pkcs11-sidecar /run/ti-hsm-pkcs11-sidecar
# Docker and compose ask the same as a Kubernetes exec probe, without a shell in the image
# (servers.md rule 31); the probe reads the kept state and answers within its own 3 s.
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/ti-hsm-pkcs11-sidecar", "health", "ready"]
ENTRYPOINT ["/ti-hsm-pkcs11-sidecar"]
