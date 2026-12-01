# hmmly-keys

Small, reusable key-fingerprint and key-pin library (Rust core + browser WASM). Public repository. This session owns ONLY
this library; never assume anything about a particular application. Sister projects: hmmly-auth (read-only for us; requests
go to its owner as GitHub issues or messages) and the first consumer (bbn).

## Layout
`core/` (`hmmly-keys-core`, pure functions, sha2 only) and `wasm/` (`hmmly-keys-wasm`, wasm-bindgen wrapper; the generated JS is the JS API).

## Rules
- Spec is `docs/design-b2.md`; implement from the text, vectors are tests (never edit a vector to make a test pass).
- No storage, no randomness, no I/O, no logging of keys or ids. Errors carry stable codes only.
- `forbid(unsafe_code)`, `deny(missing_docs)`, clippy pedantic with `-D warnings`. No dead code or speculative features.
- Do not depend on hmmly-auth or opaque-ke. B1 only after the owner's decisions, a design doc with vectors, and an independent review.
- Before every commit: `cargo fmt`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`,
  `cargo test --workspace --all-features`, plain `cargo build --workspace --locked`, `cargo doc`, `scripts/test-wasm.sh`.
- Before a release: `cargo deny check`, `scripts/release-assets.sh`, `cargo +1.85.0 check --workspace --locked`.
- Consumers pin tags. The bot cannot push `.github/workflows` or tags: the owner copies `ci/workflows/*` and tags in the web UI.
- Rebase onto main before pushing, never force. No secrets in this public repo.
