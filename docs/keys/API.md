# hmmly-keys API (0.7.0: B2, B1 and sealed box; 0.5.1 in the former hmmly-keys repository is the last standalone release)

> **Review status:** reviewed only by AI agents (the three project agents, with independent re-implementations of the test vectors). There has been **no independent human cryptographic review**. The formats `hk1` (pins) and `hw1` (wrapped key) are provisional and may change.

Consumers pin a git tag, vendor the release files (`hmmly_keys_wasm_bg.wasm`, `hmmly_keys_wasm.js`, `.d.ts`), check
`hmmly-keys-wasm.SHA256SUMS`/`hmmly-keys-wasm.SRI` (the wasm, js and d.ts files keep their names; `hmmly-keys-wasm.BUILD-INFO` records commit, tag, crate and tools), and may rebuild with `scripts/verify-release.sh hmmly-keys-wasm hmmly-keys-wasm.SHA256SUMS`. No inline script, no eval; needs `wasm-unsafe-eval`.
Initialize with the glue's default export (`await init(url)`), then call:

- `fingerprint(ownAccount: string, ownKey: Uint8Array, theirAccount: string, theirKey: Uint8Array) -> string` — 8 groups of 4 digits.
- `observe_key(stored: string | null, viewer, contact, key: Uint8Array) -> { outcome: "first"|"same"|"changed", verified: boolean, pin: string | null }` — `pin` only for `first` (store it). `changed` never alters the stored pin.
- `accept_key_change(viewer, contact, key) -> string` — pin to store after the user accepts a new key.
- `mark_key_verified(stored, viewer, contact, key) -> string` — throws `KEY_MISMATCH` / `BAD_PIN`.

Errors are thrown as the exact strings `EMPTY_ACCOUNT`, `EMPTY_KEY`, `BAD_PIN`, `KEY_MISMATCH`. Keys are raw bytes
(65-byte `0x04`-prefixed P-256 point for bbn), identical on both sides; account ids are stable, non-empty UTF-8. The
application validates key format and stores pins (opaque strings, per viewer). Semantics, limits and vectors:
`design-b2.md`.

## B1: wrapped private key (pre-release, reviewed only by AI agents; see `design-b1.md`)
- `wrap_private_key(privateKey: Uint8Array, password: Uint8Array, exportKey: Uint8Array /*64*/, account: string) -> string` — returns an `hw1:` blob. **`privateKey`, `password` and `exportKey` are overwritten with zeros by the call** (also on error); pass copies if you still need them. Salt and nonce are generated inside; there is no way to supply them.
- Passwords are used byte for byte: normalize them to Unicode NFC (not NFKC) in the application, identically for OPAQUE and here.
- `unwrap_private_key(blob, password, exportKey, account) -> Uint8Array` — PKCS#8 bytes. Parameter limits are checked before any work. This is also the **unlock** call: standalone, no state kept, and it needs the password as well as the fresh export key (the password is what Argon2id protects; an export-key-only unlock is deliberately not offered). `password` and `exportKey` are overwritten with zeros by the call, also on error.
- **Memory after a call:** the WASM keeps no key between calls. Inside the call, the derived keys and the Argon2id memory are zeroed when dropped. The glue's copies of the inputs are zeroed by the call itself (that is why the caller's arrays end up zero). The one thing the library cannot wipe is the glue's copy of the returned PKCS#8 bytes: one freed copy stays in WASM memory until later allocations overwrite it, and the returned `Uint8Array` is yours to wipe (`fill(0)`).
- **Lock pattern (no library call needed):** `const k = await crypto.subtle.importKey('pkcs8', bytes, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']); bytes.fill(0);` gives a non-extractable key that structured-clones into IndexedDB. Keep it there only with an expiry the application enforces, and treat it as a capability: script running in your origin can still use it (not read it) while it exists. The smoke test covers this pattern.
- `blob_needs_rewrap(blob) -> boolean` — re-wrap at the next login when true.

Errors (exact strings): `EMPTY_ACCOUNT`, `EMPTY_PASSWORD`, `EMPTY_KEY`, `KEY_TOO_LARGE`, `BAD_EXPORT_KEY`, `BAD_BLOB`,
`PARAMS_BELOW_MINIMUM`, `PARAMS_ABOVE_MAXIMUM`, `DECRYPT_FAILED`, `RNG_FAILED`, `INPUT_TOO_LARGE`, `INTERNAL`. Account at most 1024 bytes, password at most 4096. After migration never fall back to the legacy blob. The application must make the new blob and
the new OPAQUE record one atomic update on a password change (design-b1.md section 6).

## Sealed box (pre-release, AI-reviewed only; see `design-seal.md`)
- `generate_sealing_keypair() -> { privateKey: Uint8Array /*PKCS#8*/, publicKey: Uint8Array /*raw 65*/ }`
- `seal_to_key(recipientPublic: Uint8Array /*raw 65*/, plaintext: Uint8Array, context: Uint8Array) -> Uint8Array` — `context` is mandatory (1-1024 bytes) and domain-separates; plaintext up to 8 MiB; output = 82 + plaintext bytes.
- `derive_sealing_keypair(accountPrivate: Uint8Array /*PKCS#8*/, label: Uint8Array) -> { privateKey, publicKey }` — deterministic, one-way; **seal to this derived key, never to the account key itself** (label 1-1024 bytes; errors `EMPTY_LABEL`, `TOO_LARGE`, `BAD_PRIVATE_KEY`).
- `open_sealed(recipientPrivate: Uint8Array /*PKCS#8*/, sealed: Uint8Array, context: Uint8Array) -> Uint8Array`

Errors (exact strings): `BAD_PUBLIC_KEY`, `BAD_PRIVATE_KEY`, `BAD_SEALED`, `DECRYPT_FAILED`, `TOO_LARGE`, `EMPTY_CONTEXT`, `EMPTY_LABEL`, `RNG_FAILED`, `INTERNAL`.
Anyone with the public key can seal: authenticate the sender and the recipient key yourself, and put a nonce in `context`.

Native Rust (services): depend on the tag, `hmmly-keys-core = { git = "https://github.com/biffjezos/hmmly-security", tag = "v0.7.0" }`,
then `hmmly_keys_core::seal::{generate_keypair, seal, open}` (private material is returned in `Zeroizing` types).
