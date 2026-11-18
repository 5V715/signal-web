# syntax=docker/dockerfile:1
# SPDX-License-Identifier: AGPL-3.0-only
#
# signal-web relay + signed bundle, multi-arch (linux/arm64, linux/arm/v7, linux/amd64).
#
#   docker buildx build --platform linux/arm64,linux/arm/v7,linux/amd64 -t IMAGE .
#
# The bundle is NOT built here: dist/ must already hold a bundle from
# scripts/bundle.sh plus the owner's manifest.sig. The `verified` stage runs
# `signer verify dist keys/release.pub` and the build fails if it does not pass.
#
# Every RUN stage executes on the build host ($BUILDPLATFORM); the relay is
# cross-compiled to a static musl binary with cargo-zigbuild (zig as the
# cross linker; no per-target C toolchains, no QEMU). The final stage is
# `scratch`, which contains no shell, so it needs no emulation either.

ARG RUST_IMAGE=rust:1-bookworm
ARG CARGO_ZIGBUILD_VERSION=0.24.1
ARG ZIGLANG_VERSION=0.16.0

# ---- toolchain: rust + zig + cargo-zigbuild, sources limited to relay + signer
FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS toolchain
ARG CARGO_ZIGBUILD_VERSION
ARG ZIGLANG_VERSION
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# Distro packages track bookworm security updates (not pinned); the build tools are pinned above.
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-venv file \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/zig \
 && /opt/zig/bin/pip install --no-cache-dir "cargo-zigbuild==${CARGO_ZIGBUILD_VERSION}" "ziglang==${ZIGLANG_VERSION}" \
 && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf
ENV PATH="/opt/zig/bin:${PATH}" \
    CARGO_TERM_COLOR=never \
    CARGO_PROFILE_RELEASE_STRIP=true \
    CARGO_PROFILE_RELEASE_LTO=true \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY .cargo .cargo
COPY relay relay
COPY tools/signer tools/signer
# The workspace also lists core/ (libsignal via git, wasm). It is not needed
# here, so drop it from the members; cargo then only prunes unused lock entries
# (versions of everything else stay as locked).
RUN sed -i 's#^members = .*#members = ["tools/signer", "relay"]#' Cargo.toml \
 && grep -q '^members = \["tools/signer", "relay"\]$' Cargo.toml

# ---- signer for the build host (used only to verify dist/)
FROM toolchain AS signer
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=signal-web-target-host \
    cargo build --release -p signer \
 && install -m 0755 target/release/signer /usr/local/bin/signer

# ---- refuse a bundle that does not verify against the committed public key
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS verified
COPY --from=signer /usr/local/bin/signer /usr/local/bin/signer
COPY keys/release.pub /release.pub
COPY dist /dist
RUN signer verify /dist /release.pub \
 && test -f /dist/manifest.sig \
 && chmod -R a+rX,go-w /dist

# ---- relay, cross-compiled for $TARGETPLATFORM
FROM toolchain AS relay
ARG TARGETPLATFORM
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=signal-web-target-${TARGETPLATFORM} \
    set -eu; \
    case "${TARGETPLATFORM}" in \
      linux/amd64)  target=x86_64-unknown-linux-musl ;; \
      linux/arm64)  target=aarch64-unknown-linux-musl ;; \
      linux/arm/v7) target=armv7-unknown-linux-musleabihf ;; \
      *) echo "unsupported TARGETPLATFORM ${TARGETPLATFORM}" >&2; exit 1 ;; \
    esac; \
    cargo zigbuild --release -p relay --target "$target"; \
    install -m 0755 "target/$target/release/relay" /relay; \
    file /relay > /tmp/file.txt; cat /tmp/file.txt; grep -Eq 'statically linked|static-pie linked' /tmp/file.txt

# ---- final image: static binary + signed bundle, nothing else
FROM scratch
ARG VERSION=dev
LABEL org.opencontainers.image.title="signal-web" \
      org.opencontainers.image.description="Browser Signal client: signed web bundle and WebSocket-to-TCP relay" \
      org.opencontainers.image.source="https://github.com/5V715/signal-web" \
      org.opencontainers.image.url="https://github.com/5V715/signal-web" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=relay /relay /relay
COPY --from=verified /dist /srv/signal-web
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/relay"]
