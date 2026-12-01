# Changelog

> **Review status:** reviewed only by AI agents (the three project agents, with independent re-implementations of the test vectors). There has been **no independent human cryptographic review**. The formats `hk1` (pins) and `hw1` (wrapped key) are provisional and may change.

## 0.2.0 (pre-release)
- B1: `wrap_private_key`, `unwrap_private_key`, `blob_needs_rewrap` (`hw1` format: Argon2id + OPAQUE export key, HKDF-SHA256, AES-256-GCM).
  Review fixes (hmmly-auth): exact parameter/length rules in the spec, strings bounded before decoding, no fail-open key default, account/password bounds, provisional ceiling 128 MiB / t=4.
  Vectors W1-W6 reproduced by an independent Python implementation. Reviewed only by AI agents.

## 0.1.0 (never tagged, included in 0.2.0)
- B2: `fingerprint`, `observe`/`observe_key`, `accept_change`/`accept_key_change`, `mark_verified`/`mark_key_verified`.
  All 11 known-answer vectors (F1-F6, P1-P3, A1) pass in Rust and under Node.
