FROM golang:1.27-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
ARG VERSION=dev
# GO_TAGS is empty for production. Set GO_TAGS=mockidp to bake in the co-hosted non-prod mock OpenID Provider
# (the e2e harness does this); production images leave it empty so the mock is not compiled at all.
ARG GO_TAGS=""
WORKDIR /src
COPY . ./
RUN CGO_ENABLED=0 GOOS=linux go build \
	-tags "${GO_TAGS}" \
	-ldflags "-X github.com/gematik/zero-lab/go/pdp.Version=${VERSION}" \
	-o /out/zero-pdp ./pdp/cmd/zero-pdp

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# Binary in /app, config + secrets mounted at the WORKDIR /etc/pdp without shadowing the executable.
COPY --from=build /out/zero-pdp /app/zero-pdp
# Not root, and no passwd entry: the platform may assign any UID (OpenShift does), always with
# group 0, so what the program reads or writes is the group 0's.
USER 65532:0
WORKDIR /etc/pdp
ENTRYPOINT ["/app/zero-pdp"]
