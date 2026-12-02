#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Install the tools that turn the sources into the wasm core, pinned: the Rust
# toolchain, wasm-pack and wasm-bindgen-cli (cargo install --locked --version, built
# against each crate's own Cargo.lock). Used by ci (wasm) and release (dist), so
# the bundle the owner signs is built with the same tools CI tested. To change a
# pin, edit it here, in a commit.
#   wasm-bindgen-cli is not pinned separately: it must equal the wasm-bindgen crate
#   in Cargo.lock (wasm-bindgen refuses a mismatched CLI), so it is read from there.
set -euo pipefail

RUST_VERSION=1.97.0
WASM_PACK_VERSION=0.15.1

root=$(cd "$(dirname "$0")/.." && pwd)
WASM_BINDGEN_VERSION=$(awk '/^name = "wasm-bindgen"$/ {getline; gsub(/[^0-9.]/, "", $0); print; exit}' "$root/Cargo.lock")
[[ $WASM_BINDGEN_VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "install-build-tools: no wasm-bindgen version in Cargo.lock" >&2; exit 1; }

rustup toolchain install "$RUST_VERSION" --profile minimal --target wasm32-unknown-unknown
rustup default "$RUST_VERSION"
cargo install --locked --version "$WASM_PACK_VERSION" wasm-pack
cargo install --locked --version "$WASM_BINDGEN_VERSION" wasm-bindgen-cli

[ "$(rustc --version | cut -d' ' -f2)" = "$RUST_VERSION" ] || { echo "install-build-tools: wrong rustc" >&2; exit 1; }
[ "$(wasm-pack --version | cut -d' ' -f2)" = "$WASM_PACK_VERSION" ] || { echo "install-build-tools: wrong wasm-pack" >&2; exit 1; }
[ "$(wasm-bindgen --version | cut -d' ' -f2)" = "$WASM_BINDGEN_VERSION" ] || { echo "install-build-tools: wrong wasm-bindgen" >&2; exit 1; }
echo "tools: rustc $RUST_VERSION, wasm-pack $WASM_PACK_VERSION, wasm-bindgen $WASM_BINDGEN_VERSION"
