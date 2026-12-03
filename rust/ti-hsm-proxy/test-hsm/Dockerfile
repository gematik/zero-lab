# A central test HSM and the sidecars that only connect to it (TASK-478), for development and
# test operation, never production. Build from rust/, the workspace:
#
#   docker build -f ti-hsm-proxy/test-hsm/Dockerfile --target hsm -t hsm-proxy-test-hsm .
#   docker build -f ti-hsm-proxy/test-hsm/Dockerfile --target connector -t hsm-proxy-connector .
#   docker build -f ti-hsm-proxy/test-hsm/Dockerfile --target forwarder -t hsm-proxy-forwarder .
#
# hsm: SoftHSM2, held by one p11-kit server process that serves it on the Unix socket
# /run/p11/hsm.sock. One process holds the token, so every connector sees the same keys and
# SoftHSM2's file store has one writer.
# connector: hsm-proxy and hsm-provision with p11-kit-client.so, the module that forwards every
# PKCS#11 call to that socket (P11_KIT_SERVER_ADDRESS). hsm-proxy loads it as it loads a
# vendor's module, by path and SHA-256, and finds the keys provisioned once.
#
# p11-kit forwards a module to trusted processes on one host; its RPC has no authentication, so
# who reaches the socket uses the token. That fits a socket shared on one host (compose, one
# pod). Across pods, forwarder carries the socket over TCP in plaintext the operator accepts
# (TASK-482, forwarder.sh).
#
# SoftHSM2 2.7.0 and p11-kit 0.26.6, the latest releases, built from their pinned archives on
# trixie, the base of the production image (Dockerfile), so p11-kit-client.so can be mounted
# into it as well. Everything here may be redistributed: SoftHSM2 BSD-2-Clause, p11-kit
# BSD-3-Clause.

FROM rust:1.99-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07 AS build
WORKDIR /src
COPY . ./
RUN cargo build --release --locked -p ti-hsm-proxy --bins --features simulator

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
 && mkdir -p /out/run/p11 /out/run/hsm /out/run/pin /out/var/lib/softhsm/tokens /out/usr/local/lib \
 && ln -s "/$(cd /out && ls -d usr/lib/*/pkcs11/p11-kit-client.so)" /out/usr/local/lib/p11-kit-client.so \
 && printf 'directories.tokendir = /var/lib/softhsm/tokens\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n' > /out/softhsm2.conf

# distroless/cc: glibc, libgcc, libstdc++ and OpenSSL's libcrypto, no shell, user 65532.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 AS hsm
COPY --from=native /out/usr/ /usr/
COPY --from=native /opt/softhsm/lib/softhsm/libsofthsm2.so /opt/softhsm/lib/libsofthsm2.so
COPY --from=native /out/softhsm2.conf /etc/softhsm2.conf
COPY --from=native --chown=65532:0 --chmod=0775 /out/run/p11 /run/p11
COPY --from=native --chown=65532:0 --chmod=0775 /out/var/lib/softhsm/tokens /var/lib/softhsm/tokens
ENV SOFTHSM2_CONF=/etc/softhsm2.conf
# The socket and the token directory are the paths it writes: a volume shared with the
# connectors over /run/p11, a volume over /var/lib/softhsm/tokens that outlives a restart. They
# are the group 0's, so that any UID the platform assigns (OpenShift) can write them.
USER 65532:0
# distroless's nonroot works in /home/nonroot, mode 700 and the user 65532's: another UID could
# not start there.
WORKDIR /
ENTRYPOINT ["/usr/bin/p11-kit", "server", "--foreground", "--name", "/run/p11/hsm.sock", \
            "--provider", "/opt/softhsm/lib/libsofthsm2.so", "pkcs11:"]

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 AS connector
COPY --from=native /out/usr/ /usr/
COPY --from=build /src/target/release/hsm-proxy /src/target/release/hsm-provision /usr/local/bin/
# The sidecar's socket and the provisioned PIN: a tmpfs or emptyDir each, the group 0's.
USER 65532:0
# distroless's nonroot works in /home/nonroot, mode 700 and the user 65532's: another UID could
# not start there.
WORKDIR /
COPY --from=native --chown=65532:0 --chmod=0775 /out/run/hsm /run/hsm
COPY --from=native --chown=65532:0 --chmod=0775 /out/run/pin /run/pin
ENV HSM_PROXY_PKCS11_MODULE_PATH=/usr/local/lib/p11-kit-client.so \
    P11_KIT_SERVER_ADDRESS=unix:path=/run/p11/hsm.sock \
    HSM_PROXY_GCM_IV=random
ENTRYPOINT ["/usr/local/bin/hsm-proxy"]

# socat (GPL-2.0, a tool beside the code, not linked) with forwarder.sh; a shell is needed for
# the acceptance check, so this one is not distroless. Test-only, like everything here.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS forwarder
RUN apt-get update \
 && apt-get install -y --no-install-recommends socat \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/p11 \
 && chown 65532:0 /run/p11 \
 && chmod 0775 /run/p11
COPY ti-hsm-proxy/test-hsm/forwarder.sh /usr/local/bin/forwarder
USER 65532:0
ENTRYPOINT ["/usr/local/bin/forwarder"]
