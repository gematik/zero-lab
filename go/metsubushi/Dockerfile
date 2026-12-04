# Go cross-compiles for the target platform on the build host: the image of each platform is
# only copied onto scratch, so neither arm64 nor amd64 needs an emulator.
FROM --platform=$BUILDPLATFORM golang:1.27-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS build

ARG VERSION=dev
ARG TARGETOS TARGETARCH

WORKDIR /src

# Copy the whole go workspace so go.work resolves the metsubushi module.
COPY . ./

RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -o /out/metsubushi ./metsubushi

# scratch — the lightest possible runtime (no distro, shell, or package manager).
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/metsubushi /app/metsubushi

# Not root, and no passwd entry: the platform may assign any UID (OpenShift does), always with
# group 0, so what the program reads or writes is the group 0's.
USER 65532:0
WORKDIR /app
EXPOSE 8080
ENV PORT=8080
ENTRYPOINT ["/app/metsubushi"]
