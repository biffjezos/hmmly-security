# hmmly-keys sealed box (format `seal` v1)

> **Review status:** reviewed only by AI agents (the project agents; the construction is the standard HPKE, RFC 9180, and is checked against the official test vector and two independent implementations). There has been **no independent human cryptographic review**. The format is provisional and may change.

**Status:** the sealed box is in 0.4.0 and `derive_sealing_keypair` (section 4b) in 0.4.1, implemented at the request of the first consumer (approved by the owner on 2026-12-02).

## 1. What it is, and what it is not
Public-key encryption to a P-256 key: anyone holding the recipient's public key can encrypt a message that only the
holder of the matching private key can read. Used by the first consumer to send webcam frames to a verification service's
ephemeral key, and to seal a headshot to the user's own account key.

**Not provided:** sender authentication (anyone with the public key can seal, so authenticate the sender in the
application), replay protection (put a nonce in `context`), forward secrecy against later compromise of the recipient's
private key, or hiding the plaintext length (the ciphertext is exactly 82 bytes longer than the plaintext).

## 2. Construction
HPKE, RFC 9180, single-shot encryption in **base mode**: KEM DHKEM(P-256, HKDF-SHA256) `0x0010`, KDF HKDF-SHA256
`0x0001`, AEAD AES-256-GCM `0x0002`. Implemented in this repository (not a third-party HPKE crate) on the RustCrypto
primitives `p256`, `hkdf`, `sha2`, `aes-gcm`, and verified against the official RFC 9180 / CFRG test vector for this
exact suite (`core/tests/hpke-p256-aes256gcm-rfc9180.json`: KEM shared secret, key, base nonce, ciphertext).

- `info` = `lp("hmmly-keys/seal/v1") || lp(context)` where `lp(x)` is the 4-byte big-endian length followed by `x`.
  The caller's `context` is non-empty and at most 1024 bytes; it is the domain separation (a ciphertext for one purpose
  cannot be opened for another).
- HPKE `aad` = empty. HPKE binds the ephemeral public key `enc` and the recipient public key into the key schedule.
- A fresh ephemeral P-256 key is drawn from the OS RNG for every seal (rejection-sampled: a zero or out-of-range scalar is
  redrawn). The AES key and nonce are derived from the key schedule; the caller and the RNG never choose a nonce.
- Output: `0x01 || enc || ciphertext || tag`, where `enc` is the 65-byte uncompressed SEC1 point (`0x04 || x || y`) and
  the tag is 16 bytes. Total length = 82 + plaintext length.
- Keys: public key = the raw 65-byte uncompressed point (WebCrypto `exportKey('raw')`); private key = PKCS#8 bytes
  (WebCrypto `exportKey('pkcs8')`, with or without the embedded public key).

## 3. Operations and checks
- `generate_keypair()` returns `(private PKCS#8, public raw 65)`.
- `seal(recipient_public, plaintext, context)`: `context` empty gives `EMPTY_CONTEXT`; `context` over 1024 bytes or
  `plaintext` over 8 MiB (8,388,608 bytes) gives `TOO_LARGE`; a public key that is not exactly 65 bytes with prefix `0x04`
  on the P-256 curve gives `BAD_PUBLIC_KEY` (the identity, compressed or hybrid encodings, and off-curve points are all refused).
- `open(recipient_private_pkcs8, sealed, context)`: `context` as above; `sealed` shorter than 82 bytes, longer than
  82 + 8 MiB, or with a version byte other than `0x01` gives `BAD_SEALED`; a private key that is not a P-256 PKCS#8 key
  gives `BAD_PRIVATE_KEY`; an ephemeral public key that is invalid (off the curve, identity) gives `BAD_SEALED` before any
  key agreement; a wrong key, a wrong context, or any altered byte gives `DECRYPT_FAILED` (deliberately one code).
- Errors carry stable codes only: `BAD_PUBLIC_KEY`, `BAD_PRIVATE_KEY`, `BAD_SEALED`, `DECRYPT_FAILED`, `TOO_LARGE`,
  `EMPTY_CONTEXT`, `EMPTY_LABEL`, `RNG_FAILED`, `INTERNAL`.
- Randomness can be injected only behind the `deterministic` cargo feature (for vectors); the released WASM refuses to build with it.

## 4. Application requirements (security-relevant, not enforceable here)
1. **Authenticate the recipient key.** A client that receives a service's public key over a channel the same party
   controls (for example the public server) can be given the attacker's key. Sign it with a pinned long-lived key or
   equivalent.
2. **Authenticate the sender and prevent replay** at the application layer; include a per-session nonce in `context`.
3. **Do not reuse one static private key for other ECDH protocols** unless every protocol derives keys through a KDF with
   its own domain separation. The sealed box is domain-separated; a protocol that uses the raw ECDH output as a key is not,
   and sharing a key across them is a cross-protocol risk. A separate sealing key per account is the clean option.
4. Bound input sizes in the receiving service well below the 8 MiB library limit.
5. Services that must hold the private key only in RAM should use the native Rust API (zeroizing types); a private key
   returned to JavaScript cannot be wiped.

## 4b. Derived sealing key (seal to this, not to the account key)
Sealing to an account key that is also used for other ECDH protocols puts one static key into two protocols. Where the
other protocol uses the raw ECDH output as a symmetric key (no KDF, no domain separation), the HPKE shared secret for a
sealed box with ephemeral point `E` equals the other protocol's key for a "contact" whose key is `E` (`x(e*A) = x(a*E)`);
a server that stores sealed boxes knows every `E`. We found no practical break (recovering that key from AES-GCM
traffic is key recovery against AES-256-GCM, and the HPKE key is a one-way function of it), but it holds only while the raw
value is never exposed and opening has no observable oracle. So the library provides a derived key:

`derive_sealing_keypair(account_private_pkcs8, label) -> (sealing_private_pkcs8, sealing_public_raw65)`
- `label`: non-empty, at most 1024 bytes (`EMPTY_LABEL`, `TOO_LARGE`); the account key must be a P-256 PKCS#8 key (`BAD_PRIVATE_KEY`).
- `prk = HKDF-Extract(salt = empty, ikm = account private scalar, 32 bytes big-endian)`, `base = lp("hmmly-keys/seal-key/v1") || lp(label)`.
- For `counter = 0, 1, 2, ...` (a single byte): `candidate = HKDF-Expand(prk, base || counter, 32)`; the first candidate that is a
  valid P-256 scalar (nonzero and below the group order) is the sealing scalar. A retry has probability about 2^-32.
- Deterministic, one-way (the derived key reveals nothing about the account key), independent per label. It needs no storage:
  recompute it after unwrapping the account key. An owner who seals to themselves needs no server-served public key.
- The derived key is never equal to the account key. Seal and open exactly as in section 3, using the derived pair.

## 5. Interfaces
Rust (`hmmly_keys_core::seal`): `generate_keypair`, `seal`, `open` (plus `seal_with_ephemeral` with the `deterministic` feature).
`derive_sealing_keypair` as in 4b (Rust: `hmmly_keys_core::seal::derive_sealing_keypair`, plus `derive_sealing_keypair_skipping` with the `deterministic` feature).
Browser (WASM): `derive_sealing_keypair(accountPrivate, label) -> {privateKey, publicKey}`, `generate_sealing_keypair() -> {privateKey, publicKey}`, `seal_to_key(recipientPublic, plaintext, context) -> Uint8Array`,
`open_sealed(recipientPrivate, sealed, context) -> Uint8Array`; failures are thrown as the code strings.

## 6. Known-answer vectors
Recipient private key (raw scalar) `0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20`; the same key as PKCS#8:
`308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20a14403420004515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354`; recipient public key:
`04515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354`; ephemeral secret (injected, test only):
`2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40`.

| Id | Context | Plaintext | Sealed output |
|---|---|---|---|
| S1 | `bbn/headshot/v1/alice-id` | `hello sealed box` | `01041f140146bfb1b251f84f4ddbe0d4cdcfd77afd984a9520e35794021f8312bb9eec995a08b1fa7704df3dcc0b50a9665263fb7711f95f9f8a449c5096e47c892b9ed4a16e1f0a1c4818aead02e453baaa1f2ef51d8fa09231b6636817c52374b0` |
| S2 | `c` | empty | `01041f140146bfb1b251f84f4ddbe0d4cdcfd77afd984a9520e35794021f8312bb9eec995a08b1fa7704df3dcc0b50a9665263fb7711f95f9f8a449c5096e47c892b613f3dc5d6a8b188394645eee214ee01` |
| S3 | `bbn/verify/frames/v1/` followed by 40 times `x` | bytes `i % 251` for i in 0..1000 | `01041f140146bfb1b251f84f4ddbe0d4cdcfd77afd984a9520e35794021f8312bb9eec995a08b1fa7704df3dcc0b50a9665263fb7711f95f9f8a449c5096e47c892b12ec040e98482631a355b4e3e8a21bd26b6fd889c54fc3460ab6ce2fa45f68dc50a8e14fc6177805739c0574338f5b182eeec4a3459e494ac114b53eb6941a4c7937399ed495640d0f66467ff1f5d2bf2a011c94353f6553a92c8c875f9002d6ede10fa2a24a023bd5c9369079cb8a5e27d3742d8cf9724c6bc6d4bdb38fe338b0f95980eca661c4037d0014e9687108b623a159228d60afb267992b8bebf560182816dff82b36c25bdc879e2e5be4d97f035dc08398d36214428a46666dd70b5ef7c3cdbe38f112f9c511a1ad60ff9b4a98f0f2889da364fe13fa2e05e23c2f152eee742ea1c0d5a8aa353e889a281897075e59486c749a8d8575a9f329b68139198c82a273c7873c9d239c7cbce7b493f4ce576b375599ca4f754846a6275e26918d77a531fe247cebde2d1ec60056741ddf6a7b6ff3f6409b01d9ca8d62ecb639b987a112dd15a02bec2d9e4d068764ef669443d2714aa05377340b3636043dc120968c5d020d3512134c0ebe535e34128ea244034b2a9e75a3cccee993b0f2a383456a1d88b24469453dc94915e17b678e248395dc0eb0c3c0e3ff192e3f21029a22c8d367908ff751498c672adf3d6fb03474574e2ceb34be250e1a42c825a62f3bffeef3d7cb8d41a76d090f9734c986e72f46046d41aa15c89471e520a879f90dc681eb5f947a2ba582d5c3d7c4439de746b25b0aa82ea3b9a171121ca8c0ef5d22c48eb965c73ab6e149a40b87dc1e24e2001d81aee777171f5c9dcd0061e85ccdd92df1af3c0bcf294d16c4889ee2833322a376e21b1f6e3c71e11a2a5cf99effe6b48b84c8a9ba124a25d0696be2db937f1021b9c632c46fc327ddfdcbdcde461c05172e2cb72858d85321506b2526a9830cbcd8bffb256160c433389e4299313178a5dfdad8a984fe442f240e0a076fa66357afe65e9d47660a59bda619065370fddff4f709e8a5466882ed4651cf2d0c16eaa3189be3d4d7f769ec6dda207b7b41e12c7ac6397834caef7d502472eaf129badc33c966566ed6469e54dd51016c8aca40a724752c1cea1e8b25fcf8ef1ebc38ed6fa406d9ef7fdbbe1ed87b4ee665ed875eba76d8c86406ff6b680a56fe139cf595d43668af75edd4d0c04d6c1b8e68f24f258823a2f3fea39de2522ce440f2b99820648973204aca5430159c3cb011b3aec8a82307dc3eddd410bc39cac08e1373e634af709dc014325cb8fdfd7bf262cc8b4dd73134587a10405cdb1924491511303f912646aa3f779217059bab56316bcc488cfd0779d92b255369e8902af89520458a975c639b3e648afc990565b997315f3f869c08a866a4c62bde786343282ec64cba69ec2337b5f6024e503b77ea01ea63407ab2ae3e6aead9c9de85cebabe701e94f6fd5dcca8200c9b2e48a16fa4a61d3439da31aa9d11883a96c1` |

Derived sealing key vectors (account key = the PKCS#8 above, whose scalar is bytes `1..=32`):

| Id | Label | Skipped valid candidates | Sealing scalar | Sealing public key |
|---|---|---|---|---|
| D1 | `headshot/v1` | 0 | `{v['D1'][0]}` | `{v['D1'][1]}` |
| D2 | `other/v1` | 0 | `{v['D2'][0]}` | `{v['D2'][1]}` |
| D3 | `headshot/v1` | 1 (test hook: the first valid candidate is treated as invalid, so counter 1 is used) | `{v['D3'][0]}` | `{v['D3'][1]}` |

`docs/reference-seal.py` (Python, `cryptography`) prints them from the RFC text; the Rust code reproduces all three.
The Node smoke test contains a third implementation (WebCrypto only) that opens WASM-sealed data and seals data the WASM opens.

## 7. Tests
Official RFC 9180 vector; S1-S3; every byte of a sealed message flipped (two bit patterns) never opens; wrong context,
wrong recipient, truncation, extension; invalid public keys (identity, off-curve, (0,0), coordinates at or above p,
compressed, hybrid, wrong length, wrong prefix) and invalid ephemeral points; invalid private keys; round trips of 0, 1, 2,
1000 bytes and 8 MiB; the size and context limits at and just over the boundary; a deterministic fuzz; and guard mutation
checks (removing the version, length, context, size, binding or randomness guard each fails at least one test; the redundant
`0x04` prefix check is an equivalent mutant, because the SEC1 parser also rejects every other 65-byte prefix).
