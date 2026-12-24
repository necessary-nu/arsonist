# The guests' kernel: Amazon Linux's microvm kernel tree with Firecracker's
# own guest config for the series, plus arsonist.config and the target
# architecture's fragment. The result is a FROM scratch image holding /vmlinux
# (linux/amd64) or /Image (linux/arm64), plus /config, which hosts pull as a
# multi-arch OCI index.
#
# The build stage runs on the build machine's own architecture and
# cross-compiles when TARGETARCH differs from BUILDARCH.

FROM --platform=$BUILDPLATFORM ubuntu:24.04 AS build

ARG BUILDARCH
# BuildKit sets both for each platform it builds, and a default here would
# override it.
ARG TARGETARCH
ARG KERNEL_TAG=microvm-kernel-6.18.25-57.115.amzn2023
# Kept equal to firecracker::VERSION; a test checks.
ARG FIRECRACKER_VERSION=v1.17.0

RUN set -eu; \
    pkgs="bc bison build-essential ca-certificates curl dwarves flex libelf-dev libssl-dev python3 xz-utils"; \
    if [ "$TARGETARCH" = "amd64" ] && [ "$BUILDARCH" != "amd64" ]; then \
      pkgs="$pkgs gcc-x86-64-linux-gnu binutils-x86-64-linux-gnu"; \
    elif [ "$TARGETARCH" = "arm64" ] && [ "$BUILDARCH" != "arm64" ]; then \
      pkgs="$pkgs gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu"; \
    fi; \
    apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $pkgs && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src

RUN curl -fsSL "https://github.com/amazonlinux/linux/archive/refs/tags/${KERNEL_TAG}.tar.gz" \
    | tar -xz --strip-components=1

RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) base="microvm-kernel-ci-x86_64-6.18.config" ;; \
      arm64) base="microvm-kernel-ci-aarch64-6.18.config" ;; \
      *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o base.config \
      "https://raw.githubusercontent.com/firecracker-microvm/firecracker/${FIRECRACKER_VERSION}/resources/guest_configs/${base}"

COPY arsonist.config /src/arsonist.config
COPY arsonist-x86_64.config /src/arsonist-x86_64.config
COPY arsonist-arm64.config /src/arsonist-arm64.config

# merge_config.sh only warns when a requested value is dropped, so check
# every setting in both fragments, "is not set" lines too, against the final
# .config.
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) \
        export ARCH=x86_64; \
        arch_cfg=arsonist-x86_64.config; \
        target=vmlinux; \
        artifact=/src/vmlinux; \
        out_name=vmlinux; \
        cross=x86_64-linux-gnu- ;; \
      arm64) \
        export ARCH=arm64; \
        arch_cfg=arsonist-arm64.config; \
        target=Image; \
        artifact=/src/arch/arm64/boot/Image; \
        out_name=Image; \
        cross=aarch64-linux-gnu- ;; \
      *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    if [ "$BUILDARCH" != "$TARGETARCH" ]; then export CROSS_COMPILE="$cross"; fi; \
    scripts/kconfig/merge_config.sh -m base.config arsonist.config "$arch_cfg"; \
    make olddefconfig; \
    grep -hE '^(CONFIG_|# CONFIG_.* is not set$)' arsonist.config "$arch_cfg" >wanted; \
    missing=0; \
    while IFS= read -r opt; do \
      grep -qxF "$opt" .config || { echo "not in the final .config: $opt" >&2; missing=1; }; \
    done <wanted; \
    test "$missing" -eq 0; \
    make -j"$(nproc)" "$target"; \
    mkdir -p /out; \
    cp "$artifact" "/out/${out_name}"; \
    cp /src/.config /out/config

FROM scratch
COPY --from=build /out/ /
