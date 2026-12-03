# Utimaco's CryptoServer simulator with its PKCS#11 library and administration tools, for
# running ti-hsm-proxy's suites against a vendor's module on a private machine (TASK-389 #8).
# Never pushed or published: Utimaco's EULA allows the SDK for test and evaluation only and
# not to be made available to third parties. The SDK is not in this repository; `just
# hsm-proxy-utimaco` checks the archive's SHA-256, extracts what is needed and passes it as the
# build context `sdk`:
#
#   docker build --build-context sdk=<extracted SDK> -t hsm-proxy-utimaco:local ti-hsm-proxy/vendor/utimaco
#
# linux/amd64: the PKCS#11 library is x86_64, the simulator (bl_sim5) 32-bit x86, run with
# bookworm's i386 C library. It needs an x86_64 kernel: Rosetta does not run 32-bit code, so
# on Apple Silicon the image runs in an emulated x86_64 VM (README).

# debian:bookworm-slim
FROM --platform=linux/amd64 debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN dpkg --add-architecture i386 \
 && apt-get update \
 && apt-get install -y --no-install-recommends libc6:i386 libstdc++6 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=sdk Software/Linux/Simulator/sim5_linux /opt/utimaco/sim
COPY --from=sdk Software/Linux/x86-64/Administration/csadm Software/Linux/x86-64/Administration/p11tool2 /opt/utimaco/bin/
COPY --from=sdk Software/Linux/x86-64/Administration/key/ADMIN.key /opt/utimaco/key/
COPY --from=sdk Software/Linux/x86-64/Crypto_APIs/PKCS11_R3/lib/libcs_pkcs11_R3.so /opt/utimaco/lib/
COPY start.sh /opt/utimaco/start.sh
ENV CS_PKCS11_R3_CFG=/opt/utimaco/cs_pkcs11_R3.cfg \
    TI_HSM_PKCS11_MODULE_PATH=/opt/utimaco/lib/libcs_pkcs11_R3.so
ENTRYPOINT ["/opt/utimaco/start.sh"]
CMD ["sleep", "infinity"]
