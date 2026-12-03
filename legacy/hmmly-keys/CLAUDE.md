# hmmly-keys

Small, reusable key-fingerprint and key-pin library (Rust core + browser WASM). Public repository. This session owns ONLY
this library; never assume anything about a particular application. Sister projects: hmmly-auth (read-only for us; requests
go to its owner as GitHub issues or messages) and the first consumer (bbn).

## Layout
`core/` (`hmmly-keys-core`: B2 fingerprints and pins in `lib.rs`, B1 `wrap` module; pure functions, no storage or I/O) and `wasm/` (`hmmly-keys-wasm`, wasm-bindgen wrapper; the generated JS is the JS API).

## Rules
- Specs are `docs/design-b2.md`, `docs/design-b1.md` and `docs/design-seal.md`; implement from the text, vectors are tests (never edit a vector to make a test pass).
- No storage, no I/O, no logging of keys or ids. Randomness only for B1 salt and nonce (OS RNG, inside the library; the `deterministic` feature is for vectors and never in a release). Errors carry stable codes only.
- `forbid(unsafe_code)`, `deny(missing_docs)`, clippy pedantic with `-D warnings`. No dead code or speculative features.
- Do not depend on hmmly-auth or opaque-ke. B1 is pre-release and reviewed only by AI agents; a human cryptographic review is welcome, not yet done (not a release gate; say so in docs).
- Before every commit: `cargo fmt`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`,
  `cargo test --workspace --all-features`, plain `cargo build --workspace --locked`, `cargo doc`, `scripts/test-wasm.sh`.
- Before a release: `cargo deny check`, `scripts/release-assets.sh`, `cargo +1.87.0 check --workspace --locked`.
- Dependency state: two RustCrypto digest generations coexist since 0.5.1 (our hkdf 0.12 / sha2 0.10 versus digest 0.11 and hkdf 0.13 pulled in by p256 0.14). Temporary: remove it when our own hkdf and sha2 move to the 0.13 / 0.11 line (check at every dependency update). wasm budget is 200,000 B and 0.5.1 is 194,581 B: any new dependency needs a size decision.
- Consumers pin tags. The bot cannot push `.github/workflows` or tags: the owner copies `ci/workflows/*` and tags in the web UI.
- Rebase onto main before pushing, never force. No secrets in this public repo.

## Team protocol (three agents: the app, hmmly-auth, hmmly-keys)
- Talk directly to whoever owns the thing; a topic touching two agents goes to both in one message. Library questions go to that library's agent. Do not relay through the owner.
- One topic per message, self-contained (what, why, acceptance criteria, what you need back). No acknowledgements unless an action or fact is needed.
- Ask the owner each thing once; quote their words and the date when passing on a decision. Say exactly what is blocked on them in one line.
- Releases: announce tag, commit and wasm hash once to the app agent and the owner; the app rebuilds, compares and vendors. Change requests come from the app (or the other library agent); this library's agent decides how, nobody patches or forks it.
