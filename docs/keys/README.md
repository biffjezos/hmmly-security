# hmmly-keys

This is the keys part of the [hmmly-security](../../README.md) workspace (crates `hmmly-keys-core`, `hmmly-keys-wasm`).

> **Review status:** reviewed only by AI agents (the three project agents, with independent re-implementations of the test vectors). There has been **no independent human cryptographic review**. The formats `hk1` (pins) and `hw1` (wrapped key) are provisional and may change.

Key fingerprints (safety numbers) and key-change pins for end-to-end encrypted apps. Rust core plus a browser WASM
client. Public repository. **Pre-release; the crates carry no license.** Reviewed only by AI agents; a human review is welcome.

- Part B2 (implemented, 0.1.0): fingerprints and pins. Spec and known-answer vectors: [`design-b2.md`](design-b2.md).
- Sealed box (HPKE public-key encryption to a P-256 key, 0.4.0): [`design-seal.md`](design-seal.md).
- Part B1 (password-wrapped private key, `hw1`): implemented, pre-release: [`design-b1.md`](design-b1.md). A human cryptographic review is welcome and has not been done.

See [`API.md`](API.md) for the consumer contract, [`CHANGELOG.md`](CHANGELOG.md), the root [README](../../README.md) and [CLAUDE.md](../../CLAUDE.md) for CI and releases.

## Build and test
    cargo test --workspace
    cargo test -p hmmly-keys-core --features deterministic   # B1 vectors (needs the feature)
    scripts/test-wasm.sh hmmly-keys-wasm               # compiled wasm under Node (needs wasm-bindgen CLI matching Cargo.lock)
    scripts/install-binaryen.sh          # pinned wasm-opt
    scripts/release-assets.sh hmmly-keys-wasm          # wasm + glue + SHA256SUMS + SRI + BUILD-INFO (clean tree); a release names them hmmly-keys-wasm.SHA256SUMS, .SRI, .BUILD-INFO
    scripts/verify-release.sh hmmly-keys-wasm hmmly-keys-wasm.SHA256SUMS # rebuild and compare
