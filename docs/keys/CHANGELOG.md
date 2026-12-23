# Changelog

> Entries up to 0.5.1 are from the former `biffjezos/hmmly-keys` repository (paths, tags and git-tag dependencies are those of that repository, kept unchanged as history). From 0.7.0 see the root [CHANGELOG.md](../../CHANGELOG.md).

> **Review status:** reviewed only by AI agents (the three project agents, with independent re-implementations of the test vectors). There has been **no independent human cryptographic review**. The formats `hk1` (pins) and `hw1` (wrapped key) are provisional and may change.

## 0.5.1 (pre-release)
- **Security:** `p256` 0.13 -> 0.14 (and with it `crypto-bigint` 0.5.5 -> 0.7.11) to fix RUSTSEC-2026-0387, "multiple timing variability issues in operations intended to be constant-time" (fixed in crypto-bigint >= 0.7.6). `cargo deny check` fails on v0.4.0 to v0.5.0; use 0.5.1. The seal and key-derivation paths do handle secret scalars through `p256`, so the upgrade was preferred over an ignore. The advisory depends on compiler and CPU, and this repo has no way to measure the timing of the real build; the fix removes the identified branches upstream. Only one source line changed (`ToEncodedPoint` -> `ToSec1Point`); all vectors, the RFC 9180 vector and the cross-checks pass unchanged, wire formats are unchanged. **MSRV raised from 1.85 to 1.87** (crypto-bigint 0.7.11 requires it). wasm 174,430 -> 194,581 bytes (budget 200,000).
- Process note: the `cargo deny check` release step was not run for 0.4.0 to 0.5.0 and should have caught this; it now runs before every release.

## 0.5.0 (pre-release)
- **Breaking (WASM):** `wrap_private_key` and `unwrap_private_key` now overwrite their secret inputs (`privateKey`, `password`, `exportKey`) with zeros before returning, also on error, in the WASM memory and in the caller's arrays; pass copies to keep them. Request from the app for a locked/unlocked session: `unwrap_private_key` is documented as the standalone, stateless unlock call. Argon2id memory is now zeroed on drop (`argon2` `zeroize` feature); output bytes unchanged, all vectors pass. Residual copy of the returned key in WASM memory is documented in API.md. Non-extractable WebCrypto lock pattern documented and covered by the smoke test; no new export.

## 0.4.1 (pre-release)
- `derive_sealing_keypair(account_private, label)` (Rust `seal::derive_sealing_keypair`, WASM export of the same name, error `EMPTY_LABEL`): a deterministic, one-way sealing key derived from the account key, so one static key does not serve two protocols; seal to the derived key, never to the account key. Spec `design-seal.md` section 4b, vectors D1-D3. Sealed-box API unchanged. wasm 173,231 bytes.

## 0.4.0 (pre-release)
- Sealed box (HPKE, RFC 9180, P-256 + HKDF-SHA256 + AES-256-GCM): `generate_sealing_keypair`, `seal_to_key`, `open_sealed`; Rust `hmmly_keys_core::seal`. See `design-seal.md`. Existing exports unchanged. wasm 106,907 -> 171,087 bytes. **v0.4.0 does not contain `derive_sealing_keypair`** (it was added after the tag was created; use 0.4.1 for it).

## 0.3.0 (pre-release)
- B1: current Argon2id parameters raised to m=128 MiB, t=3, p=1 (a review found 64 MiB low for an attacker holding the database and the server secrets). Accepted ceiling raised to m<=256 MiB, t<=6; floor unchanged. `blob_needs_rewrap` is now true for 0.2.0-written blobs (64 MiB). New vector W7; W1 is now a below-current vector. API unchanged.

## 0.2.0 (pre-release)
- B1: `wrap_private_key`, `unwrap_private_key`, `blob_needs_rewrap` (`hw1` format: Argon2id + OPAQUE export key, HKDF-SHA256, AES-256-GCM).
  Review fixes (hmmly-auth): exact parameter/length rules in the spec, strings bounded before decoding, no fail-open key default, account/password bounds, provisional ceiling 128 MiB / t=4.
  Vectors W1-W6 reproduced by an independent Python implementation. Reviewed only by AI agents.

## 0.1.0 (never tagged, included in 0.2.0)
- B2: `fingerprint`, `observe`/`observe_key`, `accept_change`/`accept_key_change`, `mark_verified`/`mark_key_verified`.
  All 11 known-answer vectors (F1-F6, P1-P3, A1) pass in Rust and under Node.
