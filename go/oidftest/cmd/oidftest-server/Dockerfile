# zero-oidftest: the TEST-ONLY federation master and sektoral IDP of go/oidftest, for test clusters
# only (TASK-520); never part of a production deployment. Build from go/:
#
#   just docker-build oidftest
FROM golang:1.27-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS build
ARG VERSION=dev
WORKDIR /src
COPY . ./
RUN CGO_ENABLED=0 GOOS=linux go build \
	-ldflags "-X main.version=${VERSION}" \
	-o /out/oidftest-server ./oidftest/cmd/oidftest-server \
	&& mkdir -p /out/var/run/oidftest

FROM scratch
LABEL org.opencontainers.image.description="TEST-ONLY: the test federation of go/oidftest, for test clusters only"
# The system roots, for relying parties whose servers a public CA certified; OIDFTEST_RELYING_PARTY_TLS_CA_PATH
# replaces them.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/oidftest-server /app/oidftest-server
# Where the generated CA and trust anchor may be written, the group 0's, so that any UID can write there; a
# volume mounted over it takes it over.
COPY --from=build --chown=65532:0 --chmod=0775 /out/var/run/oidftest /var/run/oidftest
# Not root, and no passwd entry: the platform may assign any UID (OpenShift does), always with group 0.
USER 65532:0
ENTRYPOINT ["/app/oidftest-server"]
