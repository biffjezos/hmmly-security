# hmmly-security

The shared security core for every hmmly project: identity, tokens, encryption, key pinning, live-presence verification.
One Cargo workspace, one CI, one release train, one security review. Public repository. This session owns ONLY this
workspace; never assume anything about a particular application. Consumers (scriptonait, fahrstuhlmusik, fsd-17, bbn)
depend on released tags, never on path copies. The current consolidation plan lives in the rg repository: https://github.com/biffjezos/rg/blob/main/plan/consolidation-plan.md (no copy here).

## Layout
| Crate | Concern |
|---|---|
| `hmmly-auth-core` | claims, keys, signer/verifier, service tokens, assertions, policy, revocation, throttle. No HTTP, no OPAQUE. |
| `hmmly-auth-opaque` | OPAQUE cipher suite, wire format, client; with `server` also identifiers, flows, stores. |
| `hmmly-auth-axum` | axum extractors only. |
| `hmmly-auth-wasm` | browser OPAQUE client (cdylib). |
| `hmmly-keys-core` | fingerprints, key pins, password-wrapped key (B1), sealed box (HPKE P-256). |
| `hmmly-keys-wasm` | browser client for keys (cdylib). |
| `hmmly-verification-core` | sealed frame channel, pose detector (ONNX via tract), sessions, attestation payloads. |

Dependency direction: `verification -> keys-core, auth-core`; `auth-axum, auth-opaque -> auth-core`; wasm crates -> their core.
`hmmly-keys-core` must never depend on auth or opaque. Own crates are path dependencies inside the workspace.
Crate names are unchanged from the source repositories on purpose; renames are breaking and need a separate, announced step.
License: the owner decided the crates carry none and none is added.
`docs/<auth|keys|verification>/API.md` is what consumers read; keep it accurate with every change.

## Rules (the gate checks these)
- `forbid(unsafe_code)`, `deny(missing_docs)`, clippy pedantic with `-D warnings`, rustfmt (`rustfmt.toml`). All lints
  come from `[workspace.lints]`; crates say `[lints] workspace = true`. No crate-level allow. A new `allow`/`expect`
  needs the gate's clearance and is listed in the lint ledger below.
- Storage only through traits. No database dependency. No user-facing text: errors carry stable codes.
- Secrets and keys are handed in; no globals, no environment reads. Never log secrets, tokens, ids, user data, footage.
- Owner's rule: no legacy code and no backwards compatibility. These formats are fixed contracts between today's
  producers and consumers and change only together, as a breaking release (minor bump while < 1.0) with all consumers
  moved at once: OPAQUE suite, Argon2 parameters, JWT claim names, base64 wire format, key-pin/B1/seal formats,
  sealed-frame context, key-proof contents, attestation claims. Old shapes are not kept alive in the library.
- No duplicated code, no dead code, no speculative features. Third-party deps are declared once in the root
  `[workspace.dependencies]`; one version of each unless a written reason is in `deny.toml` or the changelog.
- Fail closed. Smaller attack surface wins when two designs compete.
- A new crate or public item counts as done only when a real consumer uses it (consolidation plan, section 5).
- Every `SessionStore`/`AttemptStore`/`HeadshotStore` implementation must pass its `conformance` checks.
- wasm builds go through `scripts/build-wasm.sh <crate>`; watch the size budgets in `ci/workflows/ci.yml`.

## Before every commit
`cargo fmt --all --check`, `cargo build --workspace --locked`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`,
`cargo test --workspace --all-features --locked`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked`.
Before a release also: `cargo deny --locked check`, `cargo audit`, `cargo +1.91.0 check --workspace --locked --all-targets`,
`MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly-2026-12-16 miri test -p hmmly-keys-core --features deterministic --lib --test vectors`, `scripts/test-wasm.sh <crate>` and `scripts/release-assets.sh <crate>` for both wasm crates.

## Releases
- One workspace version, one tag `vX.Y.Z` for everything. Pre-1.0 a breaking change bumps the minor version. A tag never
  moves once published; a fix is a new version. `CHANGELOG.md` at the root lists changes per crate. First release: 0.7.0.
- Pre-merge tags of the source repositories are kept with the prefix `hmmly-auth-`, `hmmly-keys-`, `hmmly-verification-`.
- Consumers pin a tag (`git = ".../hmmly-security", tag = "vX.Y.Z"`), never a branch. A wasm release publishes
  `SHA256SUMS`, `SRI`, `BUILD-INFO` per browser crate; consumers rebuild and compare.
- The bot cannot push `.github/workflows` or tags: the owner copies `ci/workflows/ci.yml` and `ci/workflows/release.yml` to exactly
  `.github/workflows/ci.yml` and `.github/workflows/release.yml` (the docs' `gh attestation verify --signer-workflow` value names that
  path) and creates the tags in the web UI.
- Public repo: never put secrets, peppers, real emails or user data in code, tests, issues or commits.

## Team protocol
- Partners: regression gate (maintainer of standards), hmmly-verification dev, hmmly-keys dev, hmmly-auth dev, and the app
  agents. Talk directly to whoever owns the thing; one topic per message, self-contained (what, why, acceptance
  criteria, what you need back). App agents may have no read access here: send exact public signatures and examples.
- Standards gate: before every push send the gate repo, branch, base sha, candidate sha and `git diff <base>...HEAD -U2`;
  push only after its ALLOW for that exact sha. Never `--no-verify`.
- Decisions about this workspace are mine; only strategic changes come from the owner.
- Pull requests: open one only when the gate has allowed everything. Never merge; the owner merges.

## Open items
- No independent human security/crypto review yet (auth, keys B1 and seal formats, verification). The owner decided that for
  keys it is not a release gate. There is no such decision for auth or verification; do not extend it. Every README says the
  code was reviewed only by AI agents and that a human review is welcome.
- Rust version: MSRV is 1.91 and is only ever raised, for all crates together; toolchain pin is 1.97.0.
- Old repositories (hmmly-auth, hmmly-keys, hmmly-verification) stay live until every app has migrated, builds and deploys.

## Lint ledger (may only shrink)
Exceptions carried over: four `#[expect]`. hmmly-keys-wasm `observe_key`: `needless_pass_by_value` (wasm-bindgen cannot take `Option<&str>`, so the stored pin arrives owned; was a plain `#[allow]`, now an `expect` with its reason). hmmly-verification-core: three `#[expect]` (one `cast_possible_truncation` in
`detect/image.rs::to_i64`; two `neg_cmp_op_on_partial_ord` in `detect/num.rs`, which make NaN fail closed). PERMANENT.
The earlier per-repository CLAUDE.md files live only in the imported git history.
