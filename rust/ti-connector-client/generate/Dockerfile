# The generator of ti-connector-client's SOAP bindings (src/api), wsdl2openapi's
# generator-rust, built from a tag whose commit is checked, with the workspace's toolchain
# and the generator's own Cargo.lock, so the same bindings come out on every machine.
# `just generate-connector` builds and runs it; nothing of it ships.

FROM rust:1.99-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07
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
