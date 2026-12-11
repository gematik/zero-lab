# Build context: go/ (`just docker-build epa`). The image carries the Go client and the
# released Rust `ti` it drives: the SMC-B identity, the IDP-Dienst flow and the VAU certificate
# checks live there.

FROM golang:1.27-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
ARG VERSION=dev
WORKDIR /src
COPY . ./
RUN CGO_ENABLED=0 GOOS=linux go build \
	-ldflags "-X github.com/gematik/zero-lab/go/epa.Version=${VERSION}" \
	./epa/cmd/zero-epa
RUN mkdir -p /out/cache /out/home /out/tmp

FROM scratch
COPY --from=build /etc/ssl /etc/ssl
COPY --from=build /src/zero-epa /app/zero-epa
# A static build, pinned by the hash in the release's SHA256SUMS.
ADD --checksum=sha256:3baf10ad20f61f61b2c21ea09b904e305840e2688c3c72204f9a4531937b44ec --chmod=755 \
	https://github.com/gematik/zero-lab/releases/download/rust%2Fti-cli%2Fv0.6.5/ti-0.6.5-x86_64-unknown-linux-musl /app/ti
# ti needs a cache for the trust material, a home for its state and a temporary directory for
# the VAU checks, all writable by the user below. A volume mounted over the cache must be too:
# group-writable for the pod's group (fsGroup; group 0 under OpenShift).
# The modes are set here: a COPY of a directory creates its target anew. Group 0 may write, so that
# any UID the platform assigns can.
COPY --from=build --chown=65532:0 --chmod=0775 /out/tmp /tmp
COPY --from=build --chown=65532:0 --chmod=0775 /out/cache /var/cache/ti
COPY --from=build --chown=65532:0 --chmod=0775 /out/home /var/lib/zero-epa
ENV EPA_TI_BIN=/app/ti
ENV TI_CACHE_DIR=/var/cache/ti
ENV TMPDIR=/tmp
ENV HOME=/var/lib/zero-epa
VOLUME /var/cache/ti

# An identity mounted from a Secret must be readable by this user or its group.
# Not root, and no passwd entry: the platform may assign any UID (OpenShift does), always with
# group 0, so what the program reads or writes is the group 0's.
USER 65532:0
WORKDIR /app
ENV PRETTY_LOGS=false
CMD ["/app/zero-epa", "proxy"]
