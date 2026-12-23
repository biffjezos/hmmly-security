# hmmly-auth

This is the auth part of the [hmmly-security](../../README.md) workspace (crates `hmmly-auth-*`).

Small, reusable authentication building blocks for Rust (axum) services and WASM clients:

- JWT claims, HS256 and Ed25519 keys with rotation, service tokens, gateway identity assertions, attestations (single-use proofs for sessions without an account) and revocation by account version or per token, session lock and `auth_time` (`hmmly-auth-core`)
- OPAQUE password-authenticated key exchange: register, login, password change, re-authentication of an existing session (`hmmly-auth-opaque`)
- axum extractors (`hmmly-auth-axum`)
- a browser OPAQUE client (`hmmly-auth-wasm`)

The library has no database code, no app routes and no user-facing text. Applications plug in storage through traits.

- Design: [ARCHITECTURE.md](ARCHITECTURE.md)
- Public API for consumers: [API.md](API.md)
- Releases: [../../CHANGELOG.md](../../CHANGELOG.md) from 0.7.0 (history up to 0.6.0: [CHANGELOG.md](CHANGELOG.md)), one semver git tag `vX.Y.Z` for the whole workspace
- Historical proposals that led to `hmmly-keys-core` (now implemented in this workspace, see [../keys/API.md](../keys/API.md)): [hmmly-keys.md](../keys/proposals/hmmly-keys.md) and [hmmly-keys-b2.md](../keys/proposals/hmmly-keys-b2.md)

**Status: pre-release, under development.** The API can still change between 0.x versions (see the changelog), the authentication code has not had an independent human review (it was reviewed only by AI agents, which share blind spots), and the crates carry no license. The same review status applies to the `hmmly-keys` formats.

Depend on a tag, never a branch:

```toml
hmmly-auth-core = { git = "https://github.com/biffjezos/hmmly-security", tag = "v0.7.0" }
```
