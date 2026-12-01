# The generator of ti-connector-client's SOAP bindings (src/api), wsdl2openapi's
# generator-rust, built from a tag whose commit is checked, with the workspace's toolchain
# and the generator's own Cargo.lock, so the same bindings come out on every machine.
# `just generate-connector` builds and runs it; nothing of it ships.

# rust:1.99.0-bookworm, the toolchain the workspace is checked with.
FROM rust@sha256:114c7a4425406451c2866b6aafe69fe29b1b298832db1277d411ac73c82d04d6
ARG WSDL2OPENAPI_TAG=v0.1.0
ARG WSDL2OPENAPI_COMMIT=a80adefc6bf62d7ee1ee87f24d285cc0c276e3af
# A tag can be moved; the commit cannot.
RUN git clone --quiet --depth 1 --branch "$WSDL2OPENAPI_TAG" \
        https://github.com/spilikin/wsdl2openapi.git /wsdl2openapi \
    && test "$(git -C /wsdl2openapi rev-parse HEAD)" = "$WSDL2OPENAPI_COMMIT"
WORKDIR /wsdl2openapi/generator-rust
RUN cargo build --quiet --release --locked \
    && cp target/release/wsdl2openapi2rust /usr/local/bin/ \
    && cargo clean
ENTRYPOINT ["wsdl2openapi2rust", "--file", "/wsdl2openapi/konnektor-6.0.1.json", \
    "--naming", "/wsdl2openapi/generator-rust/naming-kon.json", "--module-root", "crate::api"]
