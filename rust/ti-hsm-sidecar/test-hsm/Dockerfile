# A central test HSM and what the sidecars need to connect to it (TASK-478, TASK-513), for
# development and test operation, never production. Build from rust/, the workspace:
#
#   docker build -f ti-hsm-sidecar/test-hsm/Dockerfile --target hsm -t hsm-sidecar-test-hsm .
#   docker build -f ti-hsm-sidecar/test-hsm/Dockerfile --target tools -t hsm-sidecar-test-tools .
#
# hsm: SoftHSM2, held by one p11-kit server process that serves it on the Unix socket
# /run/p11-kit/hsm.sock. One process holds the token, so every connector sees the same keys and
# SoftHSM2's file store has one writer.
# tools: hsm-provision and hsm-forward, and /opt/hsm/p11-kit-client.so, the module that forwards
# every PKCS#11 call to that socket (P11_KIT_SERVER_ADDRESS). The sidecars are the production
# image (../Dockerfile): the module is mounted into it as an operator mounts a vendor's, from
# this image, and loaded by path and SHA-256; they find the keys provisioned once.
#
# p11-kit forwards a module to trusted processes on one host; its RPC has no authentication, so
# who reaches the socket uses the token. That fits a socket shared on one host (compose, one
# pod). Across pods, hsm-forward in the tools image carries the socket over TCP in plaintext
# the operator accepts (TASK-482, TASK-491).
#
# SoftHSM2 2.7.0 and p11-kit 0.26.6, the latest releases, built from their pinned archives on
# trixie, the base of the production image (Dockerfile), so p11-kit-client.so, which needs only
# the C library, can be mounted into it. Everything here may be redistributed: SoftHSM2 BSD-2-Clause, p11-kit
# BSD-3-Clause.

FROM rust:1.99-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07 AS build
WORKDIR /src
COPY . ./
RUN cargo build --release --locked -p ti-hsm-sidecar --bins --features simulator

FROM rust:1.99-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07 AS native
ARG SOFTHSM_VERSION=2.7.0
# The tag archive of github.com/softhsm/SoftHSMv2, as Homebrew's formula pins it.
ARG SOFTHSM_SHA256=be14a5820ec457eac5154462ffae51ba5d8a643f6760514d4b4b83a77be91573
ARG P11KIT_VERSION=0.26.6
# The release archive of github.com/p11-glue/p11-kit, its signature checked against the key of
# Zoltan Fridrich, who published the release (7A75A648B3F9220C, on his GitHub account).
ARG P11KIT_SHA256=5fda95dc89964af32dbd8e01b139c166717cf96c4fee3d601bcd60bdb23d23c6
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake libssl-dev meson ninja-build pkg-config xz-utils \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /softhsm
RUN curl -fsSL -o softhsm.tar.gz \
      "https://github.com/softhsm/SoftHSMv2/archive/refs/tags/${SOFTHSM_VERSION}.tar.gz" \
 && echo "${SOFTHSM_SHA256}  softhsm.tar.gz" | sha256sum -c - \
 && tar xzf softhsm.tar.gz --strip-components 1 \
 && cmake -B build -DCMAKE_BUILD_TYPE=Release -DWITH_CRYPTO_BACKEND=openssl -DENABLE_GOST=OFF \
      -DDISABLE_NON_PAGED_MEMORY=ON -DBUILD_TESTS=OFF -DCMAKE_INSTALL_PREFIX=/opt/softhsm \
 && cmake --build build -j"$(nproc)" \
 && cmake --install build
WORKDIR /p11-kit
RUN curl -fsSL -o p11-kit.tar.xz \
      "https://github.com/p11-glue/p11-kit/releases/download/${P11KIT_VERSION}/p11-kit-${P11KIT_VERSION}.tar.xz" \
 && echo "${P11KIT_SHA256}  p11-kit.tar.xz" | sha256sum -c - \
 && tar xJf p11-kit.tar.xz --strip-components 1 \
 && meson setup build --prefix=/usr --buildtype=release -Dlibffi=disabled -Dtrust_module=disabled \
      -Dsystemd=disabled -Dbash_completion=disabled -Dzsh_completion=disabled -Dgtk_doc=false \
      -Dman=false -Dnls=false -Dtest=false \
 && meson compile -C build \
 && DESTDIR=/out meson install -C build \
 && rm -rf /out/usr/include /out/usr/share \
 && mkdir -p /out/run/p11-kit /out/run/secrets/ti-hsm-pkcs11-sidecar/pin /out/var/lib/softhsm/tokens \
 && mkdir -p /out/opt/hsm && cp "$(ls -d /out/usr/lib/*/pkcs11/p11-kit-client.so)" /out/opt/hsm/ \
 && printf 'directories.tokendir = /var/lib/softhsm/tokens\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n' > /out/softhsm2.conf

# distroless/cc: glibc, libgcc, libstdc++ and OpenSSL's libcrypto, no shell, user 65532.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 AS hsm
COPY --from=native /out/usr/ /usr/
COPY --from=native /opt/softhsm/lib/softhsm/libsofthsm2.so /opt/softhsm/lib/libsofthsm2.so
COPY --from=native /out/softhsm2.conf /etc/softhsm2.conf
COPY --from=native --chown=65532:0 --chmod=0775 /out/run/p11-kit /run/p11-kit
COPY --from=native --chown=65532:0 --chmod=0775 /out/var/lib/softhsm/tokens /var/lib/softhsm/tokens
ENV SOFTHSM2_CONF=/etc/softhsm2.conf
# The socket and the token directory are the paths it writes: a volume shared with the
# sidecars over /run/p11-kit, a volume over /var/lib/softhsm/tokens that outlives a restart. They
# are the group 0's, so that any UID the platform assigns (OpenShift) can write them.
USER 65532:0
# distroless's nonroot works in /home/nonroot, mode 700 and the user 65532's: another UID could
# not start there.
WORKDIR /
ENTRYPOINT ["/usr/bin/p11-kit", "server", "--foreground", "--name", "/run/p11-kit/hsm.sock", \
            "--provider", "/opt/softhsm/lib/libsofthsm2.so", "pkcs11:"]

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 AS tools
COPY --from=native /out/usr/ /usr/
COPY --from=native /out/opt/hsm/ /opt/hsm/
COPY --from=build /src/target/release/hsm-provision /src/target/release/hsm-forward /usr/local/bin/
# The provisioned PIN and hsm-forward's socket: a tmpfs or emptyDir each, the group 0's.
USER 65532:0
# distroless's nonroot works in /home/nonroot, mode 700 and the user 65532's: another UID could
# not start there.
WORKDIR /
COPY --from=native --chown=65532:0 --chmod=0775 /out/run/secrets/ti-hsm-pkcs11-sidecar/pin /run/secrets/ti-hsm-pkcs11-sidecar/pin
COPY --from=native --chown=65532:0 --chmod=0775 /out/run/p11-kit /run/p11-kit
ENV HSM_SIDECAR_PKCS11_MODULE_PATH=/opt/hsm/p11-kit-client.so \
    P11_KIT_SERVER_ADDRESS=unix:path=/run/p11-kit/hsm.sock
ENTRYPOINT ["/usr/local/bin/hsm-provision"]
