# hmmly-keys

Small, reusable key-fingerprint and key-pin library (Rust core + browser WASM). Public repository. This session owns ONLY
this library; never assume anything about a particular application. Sister projects: hmmly-auth (read-only for us; requests
go to its owner as GitHub issues or messages) and the first consumer (bbn).

## Layout
`core/` (`hmmly-keys-core`: B2 fingerprints and pins in `lib.rs`, B1 `wrap` module; pure functions, no storage or I/O) and `wasm/` (`hmmly-keys-wasm`, wasm-bindgen wrapper; the generated JS is the JS API).

## Rules
- Specs are `docs/design-b2.md` and `docs/design-b1.md`; implement from the text, vectors are tests (never edit a vector to make a test pass).
- No storage, no I/O, no logging of keys or ids. Randomness only for B1 salt and nonce (OS RNG, inside the library; the `deterministic` feature is for vectors and never in a release). Errors carry stable codes only.
- `forbid(unsafe_code)`, `deny(missing_docs)`, clippy pedantic with `-D warnings`. No dead code or speculative features.
- Do not depend on hmmly-auth or opaque-ke. B1 is pre-release and reviewed only by AI agents; a human cryptographic review is welcome, not yet done (not a release gate; say so in docs).
- Before every commit: `cargo fmt`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`,
  `cargo test --workspace --all-features`, plain `cargo build --workspace --locked`, `cargo doc`, `scripts/test-wasm.sh`.
- Before a release: `cargo deny check`, `scripts/release-assets.sh`, `cargo +1.85.0 check --workspace --locked`.
- Consumers pin tags. The bot cannot push `.github/workflows` or tags: the owner copies `ci/workflows/*` and tags in the web UI.
- Rebase onto main before pushing, never force. No secrets in this public repo.
