# hmmly-keys

Key fingerprints (safety numbers) and key-change pins for end-to-end encrypted apps. Rust core plus a browser WASM
client. Public repository. **Pre-release, no license yet.** Not independently reviewed: do not rely on it in production
before an independent review of `docs/design-b2.md` sections 3 and 4.

- Part B2 (implemented, 0.1.0): fingerprints and pins. Spec and known-answer vectors: [`docs/design-b2.md`](docs/design-b2.md).
- Part B1 (wrapped private keys): not started; blocked on owner decisions.

See [`API.md`](API.md) for the consumer contract, [`CHANGELOG.md`](CHANGELOG.md), `ci/README.md` for CI and releases.

## Build and test
    cargo test --workspace
    scripts/test-wasm.sh                 # compiled wasm under Node (needs wasm-bindgen CLI matching Cargo.lock)
    scripts/install-binaryen.sh          # pinned wasm-opt
    scripts/release-assets.sh            # wasm + glue + SHA256SUMS + SRI + BUILD-INFO (clean tree)
    scripts/verify-release.sh SHA256SUMS # rebuild and compare
