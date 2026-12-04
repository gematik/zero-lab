# Go cross-compiles for the target platform on the build host: the image of each platform is
# only copied onto scratch, so neither arm64 nor amd64 needs an emulator.
FROM --platform=$BUILDPLATFORM golang:1.27-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS builder

ARG VERSION=dev
ARG TARGETOS TARGETARCH

WORKDIR /src

# Copy Go source into builder
COPY . ./

# Build
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build \
	-ldflags "-X main.Version=${VERSION}" \
	./zaddy/cmd/zero-caddy

# Directories Caddy writes (XDG config and data: autosaved configuration, certificates, locks;
# /tmp for its temporary files),
# writable by group 0 so that any UID the platform assigns can write them; /etc/caddy for the
# Caddyfile, which the deployment mounts.
RUN mkdir -p /out/config/caddy /out/data/caddy /out/etc/caddy /out/tmp

# scratch: the binary, the CA certificates and the media types (for the content types of
# file_server), nothing else; no shell and no package manager.
FROM scratch

ARG VERSION=dev
ARG CADDY_VERSION
ENV CADDY_VERSION=v${CADDY_VERSION}

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /etc/mime.types /etc/mime.types
COPY --from=builder /src/zero-caddy /srv/zero-caddy
COPY --from=builder --chown=65532:0 --chmod=0775 /out/config /config
COPY --from=builder --chown=65532:0 --chmod=0775 /out/data /data
COPY --from=builder --chown=65532:0 --chmod=0775 /out/tmp /tmp
COPY --from=builder /out/etc/caddy /etc/caddy

# Not root, and no passwd entry: the platform may assign any UID (OpenShift does), always with
# group 0, so what Caddy writes is the group 0's. No privilege for ports (servers.md rule 27):
# the Caddyfile listens on 8080 and 8443, and a public 80 or 443 is the Service's mapping.
USER 65532:0

ENV XDG_CONFIG_HOME=/config
ENV XDG_DATA_HOME=/data
ENV HOME=/data

LABEL org.opencontainers.image.title=zero-caddy
LABEL org.opencontainers.image.version=${VERSION}
LABEL org.opencontainers.image.source="https://github.com/gematik/zero-lab"

EXPOSE 8080
EXPOSE 8443
EXPOSE 8443/udp

WORKDIR /srv

CMD ["/srv/zero-caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
