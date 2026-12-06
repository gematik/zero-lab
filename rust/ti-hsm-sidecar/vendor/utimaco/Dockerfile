# Utimaco's CryptoServer simulator, the HSM side of the harness that runs ti-hsm-sidecar against a
# vendor's module (TASK-389 #2, #8). It holds no PKCS#11 library: the library, its configuration,
# ti-hsm-pkcs11-sidecar and the suites are mounted read-only at /opt/hsm, as an operator mounts a vendor's
# module (docs/operating.md). The simulator and ti-hsm-pkcs11-sidecar run in one container started with
# --network none, so the simulator's port 3001 is reached on the container's loopback only and
# never exposed.
#
# Never pushed or published: Utimaco's EULA allows the SDK for test and evaluation only and not
# to be made available to third parties. The SDK is not in this repository; `just
# hsm-sidecar-utimaco` checks the archive's SHA-256, extracts what is needed and passes it as the
# build context `sdk`:
#
#   docker build --build-context sdk=<extracted SDK> -t hsm-sidecar-utimaco:local ti-hsm-sidecar/vendor/utimaco
#
# linux/amd64, with trixie's i386 C library for the 32-bit simulator (bl_sim5). It needs an
# x86_64 kernel: Rosetta does not run 32-bit code, so on Apple Silicon the image runs in an
# emulated x86_64 VM (README).

FROM --platform=linux/amd64 debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN dpkg --add-architecture i386 \
 && apt-get update \
 && apt-get install -y --no-install-recommends libc6:i386 libstdc++6 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=sdk Software/Linux/Simulator/sim5_linux /opt/utimaco/sim
COPY --from=sdk Software/Linux/x86-64/Administration/csadm /opt/utimaco/bin/
COPY --from=sdk Software/Linux/x86-64/Administration/key/ADMIN.key /opt/utimaco/key/
COPY start.sh /opt/utimaco/start.sh
# The simulator keeps its devices under its own directory and its log in /tmp: the group 0's,
# so that it runs as any UID with group 0, never as root.
RUN chown -R 65532:0 /opt/utimaco/sim && chmod -R g=u /opt/utimaco/sim
USER 65532:0
ENV CS_PKCS11_R3_CFG=/opt/hsm/cs_pkcs11_R3.cfg
ENTRYPOINT ["/opt/utimaco/start.sh"]
