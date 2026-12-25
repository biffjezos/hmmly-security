# Changelog

One release train for all crates. Per-crate history before the merge: `docs/auth/CHANGELOG.md` (last 0.6.0),
`docs/keys/CHANGELOG.md` (last 0.5.1), `docs/verification/CHANGELOG.md` (last 0.1.2).

## Unreleased (0.7.0)
- hmmly-auth-core: `Throttle::admit_account` limits an account's actions (bbn's message send limit). `AttemptStore`
  gains the required, atomic `take`; hmmly-auth-opaque's `conformance::attempts` checks it.
- hmmly-auth-core: the session limit (`open_slot`, `SlotStore`, `Slot`, `SlotRequest`, `SlotRefused`,
  `conformance::slots`), moved from bbn's auth adapter (owner's decision). Storage, the limit's number and further
  reasons for a slot to be dead are the application's.
- hmmly-auth-axum: `SecurityHeaders`, `CspMode`, `CspViolation` (security headers, Content-Security-Policy and its
  reports), moved from bbn's server (owner's decision). Extra sources, the permissions policy and the report route are
  the application's; new dependency of the crate: `serde_json` (already in the workspace).
- hmmly-auth-axum: `CalledBy<C: ServiceName>`, a service token of one named service and no other, moved from bbn's auth
  adapter (owner's decision). With `Asserted` after it, it replaces bbn's `GatewayService` and `FromGateway` checks.
- hmmly-auth-core: one-time tickets (`Tickets`, `TicketStore`, `is_ticket`, `conformance::tickets` behind the
  `conformance` feature), moved from bbn's
  auth adapter (owner's decision). Lifetime, cap and the stored value are the application's.
- hmmly-auth-axum: `csrf_ok`, `from_website`, `websocket_from_website`, `origin_matches_host` and `SessionCookie`, moved
  from bbn's server (owner's decision). The `X-Requested-With` value and the cookie name are the application's.
- hmmly-auth-core: `StaticToken` (with `MIN_STATIC_TOKEN_CHARS`, `MAX_STATIC_TOKEN_BYTES`), the static server token check,
  moved from fahrstuhlmusik's `ApiToken` (owner's decision). The list of published values is passed in by the application.
  New direct dependency `subtle` (already in the lock file).
- BREAKING (hmmly-auth-core), owner's rule "no legacy code, no backwards compatibility": removed `Verifier::accept_unscoped_until`, the `unscoped_until` setting and `Kind::ALLOW_UNSCOPED`, with their tests (`tokens_in_the_previous_system_shape_still_verify`, the window cases of the issuer/audience and assertion tests) and the statements that old-system tokens and records keep verifying. A verifier that expects an issuer or audience accepts no token without it. Token and record formats are unchanged. No consuming app called `accept_unscoped_until` (checked by the gate).
- BREAKING (hmmly-auth-core), owner's decision, no shim and no fallback: HS256 and every shared-secret path are removed.
  Gone: `Signer::hs256`, `Verifier::with_hs256`, `Keys`, `UserKeys`, `ServiceKeys` (and `Keys::hs256`), the `SharedSecret`
  trait, and the no-`kid` entry. Every token is Ed25519 and must carry a `kid`: a token with an HMAC algorithm in its header
  (HS256, HS384, HS512) or without a `kid` is refused, with tests. `Kind::bound` now takes the key id as `&str`.
  `hmmly-auth-axum` needs `Arc<Verifier<User>>` / `Arc<Verifier<Service>>` as before. Migration: `Signer::<K>::ed25519(&pkcs8, "kid")`
  and `Verifier::<K>::new().with_ed25519("kid", &public)` (`generate_ed25519()` makes a pair; `signer.verifier()` gives the
  matching verifier). The `bearer` helper is unchanged. Checked by the gate: no consumer on its default branch calls the removed items.
- hmmly-auth-core: `ip_key` (the client-address key, IPv6 by /64) is public, so an application can limit failed attempts per
  client address with `Throttle::check_account`/`record_failure`/`record_success` without copying the grouping.
- CI: `.github/workflows/ci.yml` is now in the repository (moved from `ci/workflows/`); the Miri job is switched off with `if: false`
  until fahrstuhlmusik works (owner's decision).
- The three repositories are merged into this workspace with their history. Apart from the two breaking changes above no crate API changed.
- All crates share one version, one MSRV (1.91; was 1.87 keys, 1.88 auth, 1.91 verification), one lint table, one lockfile.
- `hmmly-verification-core` takes `hmmly-keys-core` and `hmmly-auth-core` from the workspace, not from git tags.
- Constant `Duration`s use `from_mins`/`from_hours` (clippy `duration_suboptimal_units` at MSRV 1.91); same values.
- Consequences for consumers: the dependency source is `hmmly-security` (tag `v0.7.0`); the browser clients are rebuilt
  from a merged `Cargo.lock`, so their SHA256SUMS differ from 0.6.0 / 0.5.1 even though the code is unchanged.
- Contract change: the minimum supported Rust version is 1.91 for every crate (hmmly-auth 0.6.0 said 1.88, hmmly-keys 0.5.1 said 1.87).
- Cargo.lock: every package is held at the version of the old locks (the newer one where they differed). Exceptions: serde_json 1.0.157 (RUSTSEC-2026-0649, -0650, -0659), serde / serde_core / serde_derive 1.0.230 (1.0.229 yanked), ecdsa 0.17.1 (0.17.0 yanked). generic-array stays 0.14.7: opaque-ke 4.1.0-pre.1 requires exactly that version, so the 0.14.9 of the old verification lock cannot be used.
- Browser client assets of a release are named per crate for the three shared files: `<crate>.SHA256SUMS`, `<crate>.SRI`, `<crate>.BUILD-INFO`; the wasm, js and d.ts file names are unchanged.
- hmmly-keys: crate sources are identical to 0.5.1 (`hmmly-keys-v0.5.1` = commit 0eacf123b554d989d27ee533d3e8d3e724167721 of the former repository, which is frozen; 0.5.1 is its last standalone release). `hmmly-keys-wasm` hash and Cargo.lock differ from 0.5.1.
- hmmly-verification: crate sources are identical to 0.1.2 (`hmmly-verification-v0.1.2` = e2a7a655e6d27fccfa405ca5468cf2c281d352b1); 0.7.0 has no API change; its behaviour follows keys-core and auth-core 0.7.0.
- hmmly-auth: crate sources are identical to 0.6.0 (123ddf655149da96d3f8e13b4afcbd073c122403) except the breaking removal above and the `Duration` constructors.
- A consumer that depends on more than one of these crates must move all of them to the same hmmly-security tag in one change; a mixed lock (old git tags next to the new workspace) would hold two copies of `hmmly-auth-core`.
- Source commit ids are not ancestors of this branch: the history was rewritten (paths) on import, so the commits have new ids. The old repositories keep the originals.
- Old tags of the source repositories are kept here with a prefix (`hmmly-auth-v0.6.0`, `hmmly-keys-v0.5.1`, `hmmly-verification-v0.1.2`). The old repositories stay online and unchanged.
