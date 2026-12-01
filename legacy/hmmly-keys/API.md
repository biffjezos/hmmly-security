# hmmly-keys API (0.3.0-pre: B2 and B1)

> **Review status:** reviewed only by AI agents (the three project agents, with independent re-implementations of the test vectors). There has been **no independent human cryptographic review**. The formats `hk1` (pins) and `hw1` (wrapped key) are provisional and may change.

Consumers pin a git tag, vendor the release files (`hmmly_keys_wasm_bg.wasm`, `hmmly_keys_wasm.js`, `.d.ts`), check
`SHA256SUMS`/`SRI`, and may rebuild with `scripts/verify-release.sh`. No inline script, no eval; needs `wasm-unsafe-eval`.
Initialize with the glue's default export (`await init(url)`), then call:

- `fingerprint(ownAccount: string, ownKey: Uint8Array, theirAccount: string, theirKey: Uint8Array) -> string` — 8 groups of 4 digits.
- `observe_key(stored: string | null, viewer, contact, key: Uint8Array) -> { outcome: "first"|"same"|"changed", verified: boolean, pin: string | null }` — `pin` only for `first` (store it). `changed` never alters the stored pin.
- `accept_key_change(viewer, contact, key) -> string` — pin to store after the user accepts a new key.
- `mark_key_verified(stored, viewer, contact, key) -> string` — throws `KEY_MISMATCH` / `BAD_PIN`.

Errors are thrown as the exact strings `EMPTY_ACCOUNT`, `EMPTY_KEY`, `BAD_PIN`, `KEY_MISMATCH`. Keys are raw bytes
(65-byte `0x04`-prefixed P-256 point for bbn), identical on both sides; account ids are stable, non-empty UTF-8. The
application validates key format and stores pins (opaque strings, per viewer). Semantics, limits and vectors:
`docs/design-b2.md`.

## B1: wrapped private key (pre-release, reviewed only by AI agents; see `docs/design-b1.md`)
- `wrap_private_key(privateKey: Uint8Array, password: Uint8Array, exportKey: Uint8Array /*64*/, account: string) -> string` — returns an `hw1:` blob. Salt and nonce are generated inside; there is no way to supply them.
- Passwords are used byte for byte: normalize them to Unicode NFC (not NFKC) in the application, identically for OPAQUE and here.
- `unwrap_private_key(blob, password, exportKey, account) -> Uint8Array` — PKCS#8 bytes. Parameter limits are checked before any work.
- `blob_needs_rewrap(blob) -> boolean` — re-wrap at the next login when true.

Errors (exact strings): `EMPTY_ACCOUNT`, `EMPTY_PASSWORD`, `EMPTY_KEY`, `KEY_TOO_LARGE`, `BAD_EXPORT_KEY`, `BAD_BLOB`,
`PARAMS_BELOW_MINIMUM`, `PARAMS_ABOVE_MAXIMUM`, `DECRYPT_FAILED`, `RNG_FAILED`, `INPUT_TOO_LARGE`, `INTERNAL`. Account at most 1024 bytes, password at most 4096. After migration never fall back to the legacy blob. The application must make the new blob and
the new OPAQUE record one atomic update on a password change (design-b1.md section 6).
