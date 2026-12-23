# Changelog

One release train for all crates. Per-crate history before the merge: `docs/auth/CHANGELOG.md` (last 0.6.0),
`docs/keys/CHANGELOG.md` (last 0.5.1), `docs/verification/CHANGELOG.md` (last 0.1.2).

## Unreleased (0.7.0)
- BREAKING (hmmly-auth-core), owner's rule "no legacy code, no backwards compatibility": removed `Verifier::accept_unscoped_until`, the `unscoped_until` setting and `Kind::ALLOW_UNSCOPED`, with their tests (`tokens_in_the_previous_system_shape_still_verify`, the window cases of the issuer/audience and assertion tests) and the statements that old-system tokens and records keep verifying. A verifier that expects an issuer or audience accepts no token without it. Token and record formats are unchanged. No consuming app called `accept_unscoped_until` (checked by the gate).
- The three repositories are merged into this workspace with their history. No crate API changed.
- All crates share one version, one MSRV (1.91; was 1.87 keys, 1.88 auth, 1.91 verification), one lint table, one lockfile.
- `hmmly-verification-core` takes `hmmly-keys-core` and `hmmly-auth-core` from the workspace, not from git tags.
- Constant `Duration`s use `from_mins`/`from_hours` (clippy `duration_suboptimal_units` at MSRV 1.91); same values.
- Consequences for consumers: the dependency source is `hmmly-security` (tag `v0.7.0`); the browser clients are rebuilt
  from a merged `Cargo.lock`, so their SHA256SUMS differ from 0.6.0 / 0.5.1 even though the code is unchanged.
- Contract change: the minimum supported Rust version is 1.91 for every crate (hmmly-auth 0.6.0 said 1.88, hmmly-keys 0.5.1 said 1.87).
- Cargo.lock: every package is held at the version of the old locks (the newer one where they differed). Exceptions: serde_json 1.0.157 (RUSTSEC-2026-0649, -0650, -0659), serde / serde_core / serde_derive 1.0.230 (1.0.229 yanked), ecdsa 0.17.1 (0.17.0 yanked). generic-array stays 0.14.7: opaque-ke 4.1.0-pre.1 requires exactly that version, so the 0.14.9 of the old verification lock cannot be used.
- Browser client assets of a release are named per crate for the three shared files: `<crate>.SHA256SUMS`, `<crate>.SRI`, `<crate>.BUILD-INFO`; the wasm, js and d.ts file names are unchanged.
- Old tags of the source repositories are kept here with a prefix (`hmmly-auth-v0.6.0`, `hmmly-keys-v0.5.1`, `hmmly-verification-v0.1.2`). The old repositories stay online and unchanged.
