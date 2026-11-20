# syntax=docker/dockerfile:1
# SPDX-License-Identifier: AGPL-3.0-only
#
# signal-web relay + signed bundle, multi-arch:
#   linux/amd64, linux/arm64, linux/arm/v7, linux/arm/v6, linux/386, linux/ppc64le, linux/riscv64
# (linux/s390x is unsupported: s390x-unknown-linux-musl is a Rust tier 3 target
# without a rustup std, and a static glibc build cannot resolve DNS in `scratch`.)
#
#   docker buildx build --platform linux/arm64,linux/arm/v7 -t IMAGE .
#
# The bundle is NOT built here: dist/ must already hold a bundle from
# scripts/bundle.sh plus the owner's manifest.sig. The `verified` stage runs
# `signer verify dist keys/release.pub` and the build fails if it does not pass.
#
# The relay depends on the private vault crates (git, 5V715/vault). The build
# never fetches them and never sees a credential: CI (or you) vendors every
# dependency first, with the deploy key in an ssh-agent on the host only:
#
#   sed -i 's#^members = .*#members = ["tools/signer", "relay"]#' Cargo.toml
#   cargo fetch && cargo vendor --locked vendor/ > .cargo/config.vendor.toml
#   git checkout Cargo.toml Cargo.lock
#
# and the build runs --offline from vendor/ (docs/RELEASE.md).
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
 && /opt/zig/bin/pip install --no-cache-dir "cargo-zigbuild==${CARGO_ZIGBUILD_VERSION}" "ziglang==${ZIGLANG_VERSION}"
ENV PATH="/opt/zig/bin:${PATH}" \
    CARGO_TERM_COLOR=never \
    CARGO_PROFILE_RELEASE_STRIP=true \
    CARGO_PROFILE_RELEASE_LTO=true \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY .cargo .cargo
COPY vendor vendor
COPY relay relay
COPY tools/signer tools/signer
# The workspace also lists core/ (libsignal via git, wasm). It is not needed
# here, so drop it from the members; cargo then only prunes unused lock entries
# (versions of everything else stay as locked). No network: every crate comes
# from vendor/ (.cargo/config.vendor.toml from `cargo vendor`, see above).
RUN sed -i 's#^members = .*#members = ["tools/signer", "relay"]#' Cargo.toml \
 && grep -q '^members = \["tools/signer", "relay"\]$' Cargo.toml \
 && test -f .cargo/config.vendor.toml \
 && cargo fetch --offline --config .cargo/config.vendor.toml
# Dependencies are resolved once here, into this shared layer. The per-platform
# builds below run --offline from vendor/ in parallel.

# ---- signer for the build host (used only to verify dist/)
FROM toolchain AS signer
RUN --mount=type=cache,target=/src/target,id=signal-web-target-host,sharing=locked \
    cargo build --offline --config .cargo/config.vendor.toml --release -p signer \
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
RUN --mount=type=cache,target=/src/target,id=signal-web-target-${TARGETPLATFORM},sharing=locked \
    set -eu; \
    case "${TARGETPLATFORM}" in \
      linux/amd64)  target=x86_64-unknown-linux-musl ;; \
      linux/arm64)  target=aarch64-unknown-linux-musl ;; \
      linux/arm/v7) target=armv7-unknown-linux-musleabihf ;; \
      linux/arm/v6) target=arm-unknown-linux-musleabihf ;; \
      linux/386)    target=i686-unknown-linux-musl ;; \
      linux/ppc64le) target=powerpc64le-unknown-linux-musl ;; \
      linux/riscv64) target=riscv64gc-unknown-linux-musl ;; \
      *) echo "unsupported TARGETPLATFORM ${TARGETPLATFORM} (see the header of this Dockerfile)" >&2; exit 1 ;; \
    esac; \
    rustup target add "$target"; \
    cargo zigbuild --offline --config .cargo/config.vendor.toml --release -p relay --target "$target"; \
    install -m 0755 "target/$target/release/relay" /relay; \
    file /relay > /tmp/file.txt; cat /tmp/file.txt; grep -Eq 'statically linked|static-pie linked' /tmp/file.txt

# ---- final image: static binary + signed bundle, nothing else
FROM scratch
ARG VERSION=dev
LABEL org.opencontainers.image.title="signal-web" \
      org.opencontainers.image.description="Browser Signal client: signed web bundle, WebSocket-to-TCP relay and vault mailbox" \
      org.opencontainers.image.source="https://github.com/5V715/signal-web" \
      org.opencontainers.image.url="https://github.com/5V715/signal-web" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=relay /relay /relay
COPY --from=verified /dist /srv/signal-web
USER 65532:65532
EXPOSE 8080
# RELAY_ALLOWED_ORIGINS is required and deliberately has no default: run with
#   -e RELAY_ALLOWED_ORIGINS=https://signal.example.org
# (the page origin(s), comma-separated). Without it, or with an invalid entry,
# /relay exits with status 2 and an error naming the variable (docs/RELEASE.md).
ENTRYPOINT ["/relay"]
