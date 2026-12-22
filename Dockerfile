# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# SPDX-License-Identifier: AGPL-3.0-only
#
# signal-web relay + signed bundle, multi-arch:
#   linux/amd64, linux/arm64, linux/arm/v7
# (Raspberry Pi 2 to 5 and Zero 2 W; the Pi 1 and Zero, ARMv6, are not built.)
#
#   docker buildx build --platform linux/arm64,linux/arm/v7 -t IMAGE .
#
# The bundle is NOT built here: dist/ must already hold a bundle from
# scripts/bundle.sh plus its manifest.sig, and keys/release.pub the public key
# that signed it (and that is pinned in dist/sw.js). The `verified` stage runs
# `signer verify dist keys/release.pub` and the build fails if it does not pass.
# Release images carry the owner's key; the CI images of `main` a throwaway key
# (see BUNDLE_SIGNER below and docs/RELEASE.md, "Images from main").
#
# The relay depends on the public vault crates (git, 5V715/vault, pinned by rev
# in Cargo.toml). `cargo fetch` gets them, and everything else, over plain https
# in the toolchain stage; no credential is involved anywhere.
#
# Every RUN stage executes on the build host ($BUILDPLATFORM); the relay is
# cross-compiled to a static musl binary with cargo-zigbuild (zig as the cross
# linker; no per-target C toolchains, no QEMU). The final stage is `scratch`,
# which contains no shell, so it needs no emulation either.
#
# Pins: cargo-zigbuild and zig by version and sha256 (tools/release-requirements.txt);
# Rust crates from Cargo.lock; the base image and the Dockerfile frontend by
# digest (the tag beside each digest is for people only). CI posts a notice when
# upstream moved, and the pins are updated on purpose, in a commit. The base
# image stays a build argument, so another digest can be passed for a one-off build.

ARG RUST_IMAGE=rust:1-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86

# ---- toolchain: rust + zig + cargo-zigbuild, sources limited to relay + signer + precompress
FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS toolchain
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# Distro packages track bookworm security updates (not pinned). cargo-zigbuild and zig
# are pinned by version and sha256 in tools/release-requirements.txt (shared with the
# release workflow; linux x86_64 wheels, so the build host must be linux/amd64).
COPY tools/release-requirements.txt /tmp/release-requirements.txt
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-venv file \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/zig \
 && /opt/zig/bin/pip install --no-cache-dir --require-hashes --only-binary :all: -r /tmp/release-requirements.txt
ENV PATH="/opt/zig/bin:${PATH}" \
    CARGO_TERM_COLOR=never \
    CARGO_PROFILE_RELEASE_STRIP=true \
    CARGO_PROFILE_RELEASE_LTO=true \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY relay relay
COPY tools/signer tools/signer
COPY tools/precompress tools/precompress
# The workspace also lists core/ (libsignal via git, wasm). It is not needed
# here, so drop it from the members; cargo then only prunes unused lock entries.
# Check that it did no more than that: every package of the pruned lock must be
# in the committed one with the same version and source.
RUN pkgs() { awk '/^name = /{n=$3} /^version = /{v=$3} /^source = /{print n, v, $3}' "$1" | sort -u; } \
 && cp Cargo.lock /tmp/Cargo.lock.committed \
 && sed -i 's#^members = .*#members = ["tools/signer", "tools/precompress", "relay"]#' Cargo.toml \
 && grep -q '^members = \["tools/signer", "tools/precompress", "relay"\]$' Cargo.toml \
 && cargo fetch \
 && test -n "$(pkgs Cargo.lock)" \
 && ! comm -13 <(pkgs /tmp/Cargo.lock.committed) <(pkgs Cargo.lock) | grep . \
 && grep -q 'github.com/5V715/vault?rev=' Cargo.lock
# Dependencies are fetched once here, into this shared layer. The per-platform
# builds below run --offline in parallel. They share no registry cache mount
# (parallel unpacking into one mount failed with ".cargo-ok File exists").

# ---- signer and precompress for the build host (used only on dist/ below)
FROM toolchain AS signer
RUN --mount=type=cache,target=/src/target,id=signal-web-target-host,sharing=locked \
    cargo build --offline --release -p signer -p precompress \
 && install -m 0755 target/release/signer /usr/local/bin/signer \
 && install -m 0755 target/release/precompress /usr/local/bin/precompress

# ---- refuse a bundle that does not verify against the committed public key,
# then add the relay's precompressed siblings (<file>.br, <file>.gz) of the
# verified files. They are not in the signed manifest: the browser decodes
# them and the service worker hashes the decoded bytes. precompress output
# depends on the file bytes only (fixed levels, no gzip name or mtime), and it
# fails unless every sibling decodes back to its original.
FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS verified
COPY --from=signer /usr/local/bin/signer /usr/local/bin/signer
COPY --from=signer /usr/local/bin/precompress /usr/local/bin/precompress
COPY keys/release.pub /release.pub
COPY dist /dist
RUN signer verify /dist /release.pub \
 && test -f /dist/manifest.sig \
 && precompress /dist \
 && test -f /dist/core/signal_web_core_bg.wasm.br \
 && test -f /dist/core/signal_web_core_bg.wasm.gz \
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
      *) echo "unsupported TARGETPLATFORM ${TARGETPLATFORM} (see the header of this Dockerfile)" >&2; exit 1 ;; \
    esac; \
    rustup target add "$target"; \
    cargo zigbuild --offline --release -p relay --target "$target"; \
    install -m 0755 "target/$target/release/relay" /relay; \
    file /relay > /tmp/file.txt; cat /tmp/file.txt; grep -Eq 'statically linked|static-pie linked' /tmp/file.txt

# ---- final image: static binary + signed bundle (+ its .br/.gz siblings), nothing else
FROM scratch
ARG VERSION=dev
# Whose key signed the bundle: `owner` (a release: the offline release key) or
# `ci-ephemeral` (an image CI built from main: a key generated for that build
# and discarded). A deployment that keeps its users' installs across updates needs `owner`.
ARG BUNDLE_SIGNER=unspecified
LABEL org.opencontainers.image.title="signal-web" \
      org.opencontainers.image.description="Browser Signal client: signed web bundle, WebSocket-to-TCP relay and vault mailbox" \
      org.opencontainers.image.source="https://github.com/5V715/signal-web" \
      org.opencontainers.image.url="https://github.com/5V715/signal-web" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}" \
      dev.silas.signal-web.bundle-signer="${BUNDLE_SIGNER}"
COPY --from=relay /relay /relay
COPY --from=verified /dist /srv/signal-web
USER 65532:65532
EXPOSE 8080
# RELAY_ALLOWED_ORIGINS is required and deliberately has no default: run with
#   -e RELAY_ALLOWED_ORIGINS=https://signal.example.org
# (the page origin(s), comma-separated). Without it, or with an invalid entry,
# /relay exits with status 2 and an error naming the variable (docs/RELEASE.md).
ENTRYPOINT ["/relay"]
