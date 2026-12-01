# hmmly-keys API (0.1.0, B2)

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
