# hmmly-security

Shared security core for the hmmly projects: identity and tokens, OPAQUE login, key fingerprints and pins,
sealed-box encryption, and live-presence verification. One workspace, one CI, one release train.

> **Review status:** written and reviewed only by AI agents. There has been **no independent human review**. The crates
> carry no license. Pre-1.0: breaking changes bump the minor version.

| Crate | What it is | Consumer docs |
|---|---|---|
| `hmmly-auth-core`, `-opaque`, `-axum`, `-wasm` | tokens, guards, OPAQUE flows, browser client | [docs/auth](docs/auth/API.md) |
| `hmmly-keys-core`, `-wasm` | fingerprints, pins, password-wrapped key, sealed box | [docs/keys](docs/keys/API.md) |
| `hmmly-verification-core` | live-presence check, sealed frames, attestation payloads | [docs/verification](docs/verification/API.md) |

Consume a release by tag: `hmmly-auth-core = { git = "https://github.com/biffjezos/hmmly-security", tag = "v0.7.0" }`.
History of the former `hmmly-auth`, `hmmly-keys` and `hmmly-verification` repositories is preserved here; their old tags
carry a prefix (for example `hmmly-auth-v0.6.0`). Plan (kept in hmmly-ml, not copied here): [backend-consolidation-plan.md](https://github.com/biffjezos/hmmly-ml/blob/main/docs/backend-consolidation-plan.md).
Working rules for contributors and agents: [CLAUDE.md](CLAUDE.md). Changes: [CHANGELOG.md](CHANGELOG.md).
