# Utimaco's CryptoServer simulator, the HSM side of the harness that runs ti-hsm-proxy against a
# vendor's module (TASK-389 #2, #8). It holds no PKCS#11 library: the library, its configuration,
# hsm-proxy and the suites are mounted read-only at /opt/hsm, as an operator mounts a vendor's
# module (docs/operating.md). The simulator and hsm-proxy run in one container started with
# --network none, so the simulator's port 3001 is reached on the container's loopback only and
# never exposed.
#
# Never pushed or published: Utimaco's EULA allows the SDK for test and evaluation only and not
# to be made available to third parties. The SDK is not in this repository; `just
# hsm-proxy-utimaco` checks the archive's SHA-256, extracts what is needed and passes it as the
# build context `sdk`:
#
#   docker build --build-context sdk=<extracted SDK> -t hsm-proxy-utimaco:local ti-hsm-proxy/vendor/utimaco
#
# linux/amd64, with bookworm's i386 C library for the 32-bit simulator (bl_sim5). It needs an
# x86_64 kernel: Rosetta does not run 32-bit code, so on Apple Silicon the image runs in an
# emulated x86_64 VM (README).

# debian:bookworm-slim
FROM --platform=linux/amd64 debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN dpkg --add-architecture i386 \
 && apt-get update \
 && apt-get install -y --no-install-recommends libc6:i386 libstdc++6 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=sdk Software/Linux/Simulator/sim5_linux /opt/utimaco/sim
COPY --from=sdk Software/Linux/x86-64/Administration/csadm /opt/utimaco/bin/
COPY --from=sdk Software/Linux/x86-64/Administration/key/ADMIN.key /opt/utimaco/key/
COPY start.sh /opt/utimaco/start.sh
ENV CS_PKCS11_R3_CFG=/opt/hsm/cs_pkcs11_R3.cfg
ENTRYPOINT ["/opt/utimaco/start.sh"]
