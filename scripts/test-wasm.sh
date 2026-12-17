#!/usr/bin/env bash
# Run the compiled browser client under Node (needs node and the wasm-bindgen CLI matching Cargo.lock).
set -euo pipefail
crate="${1:?usage: scripts/test-wasm.sh <wasm-crate>}"
lib="${crate//-/_}"
cd "$(dirname "$0")/.."
want="$(awk '/^name = "wasm-bindgen"$/ {getline; gsub(/[^0-9.]/, ""); print; exit}' Cargo.lock)"
[ "$(wasm-bindgen --version | awk '{print $2}')" = "$want" ] || { echo "wasm-bindgen CLI must be $want" >&2; exit 1; }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cargo build --locked -q -p "$crate" --target wasm32-unknown-unknown --release
wasm-bindgen --target nodejs --out-dir "$tmp" target/wasm32-unknown-unknown/release/$lib.wasm
node "crates/$crate/tests/smoke.cjs" "$tmp"
