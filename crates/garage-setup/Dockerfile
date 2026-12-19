# garage-setup's image ([spec:ars:req:garage.setup.image]): the static
# binary and nothing else, run as 65532:65532, built from this directory
# alone. Each platform's binary is cross-built on the build platform with
# rust-lld, which links Rust's own musl, so no emulated cargo runs.
FROM --platform=$BUILDPLATFORM rust:1-alpine AS build
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) echo x86_64-unknown-linux-musl ;; \
      arm64) echo aarch64-unknown-linux-musl ;; \
      *) echo "no target for $TARGETARCH" >&2; exit 1 ;; \
    esac > /target \
 && rustup target add "$(cat /target)"
WORKDIR /src
COPY . .
RUN RUSTFLAGS="-C linker=rust-lld -C linker-flavor=ld.lld -C target-feature=+crt-static" \
      cargo build --release --locked --target "$(cat /target)" \
 && mkdir /out \
 && cp "target/$(cat /target)/release/garage-setup" /out/

FROM scratch
COPY --from=build /out/garage-setup /garage-setup
USER 65532:65532
ENTRYPOINT ["/garage-setup"]
