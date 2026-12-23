# hmmly-keys part B1: password-wrapped private key, format `hw1` (design, implemented in 0.2.0-pre)

> **Review status:** reviewed only by AI agents (the three project agents, with independent re-implementations of the test vectors). There has been **no independent human cryptographic review**. The formats `hk1` (pins) and `hw1` (wrapped key) are provisional and may change.

**Status:** approved by the owner (decisions in section 1); implemented; reviewed only by AI agents. A human
cryptographic review is welcome and has not been done; it is not a release gate (owner's decision). Reference implementation for the
vectors: [`reference-b1.py`](reference-b1.py) (Python, `argon2-cffi` and `cryptography`). Implement from this text and
compare with the vectors; do not copy the script.

## 1. Decisions (owner-approved consensus of the three project agents)

| Topic | Decision |
|---|---|
| Wrap key | Argon2id of the password **and** the OPAQUE export key (defence in depth) |
| Recovery | None in v1, no server escrow ever. Password change re-wraps; reset loses the key (the app says so). The version byte allows a user-held recovery slot later. |
| Argon2id | current m=128 MiB, t=3, p=1 (raised from 64 MiB in 0.3.0 after a review; memory is what limits GPU attackers); accepted range floor m>=32 MiB, t>=2, p=1 to ceiling m<=256 MiB, t<=6, p=1 (raise the ceiling only together with a client update) |
| AEAD | AES-256-GCM, 96-bit nonce, WebCrypto-compatible; implemented once, inside the library |
| Randomness | salt and nonce are generated inside the library from the OS RNG. Caller-supplied randomness exists only behind the `deterministic` cargo feature (vectors) and is never in a released build. |
| Review | AI agents only (independent re-implementations of the vectors); a human cryptographic review is welcome, not yet done, and is not a gate (owner's decision) |
| Devices | roughly 2022 and newer phones plus iOS Safari |

## 2. What it protects, and what it does not
The server stores one opaque string per account. A database leak alone gives an attacker neither the password nor the
OPAQUE server secret, so offline guessing is impossible. With the database **and** the server secrets the attacker still
pays Argon2id (128 MiB, 3 passes) per guess. A weak password is still weak. A compromised device or delivered code is
out of scope. JavaScript keeps copies of the password and of the returned PKCS#8 that Rust cannot wipe; the library
zeroizes its own intermediates on a best-effort basis and promises nothing more.

## 3. Primitives and notation
`lp(x)` = `len(x)` as 4-byte big-endian followed by `x`. Strings are UTF-8 as given (no normalization). Inputs:
- `private_key`: 1 to 16384 bytes (PKCS#8 for P-256 is about 138);
- `password`: non-empty bytes, hashed exactly as given. **The caller normalizes** (Unicode NFC, not NFKC, once, the same way
  for OPAQUE and for this library): the same typed password can reach the application as NFC on one device and NFD on
  another, which would make the blob undecryptable (`DECRYPT_FAILED`);
- `export_key`: exactly 64 bytes (the OPAQUE export key);
- `account`: non-empty UTF-8 of at most 1024 bytes, stable and never reassigned (same rule as B2); the password is at most 4096 bytes (longer: `INPUT_TOO_LARGE`).

**Argon2id** (RFC 9106, version 0x13): password, salt (16 bytes), memory `m` KiB, passes `t`, lanes `p`, 32 bytes out,
no secret, no associated data.

**Wrap key:** `HKDF-SHA256` (RFC 5869), salt = the blob's 16-byte salt, `ikm = lp(argon_out) || lp(export_key)`,
`info = lp("hmmly-keys/wrap/v1") || lp(account)`, 32 bytes out.

**AAD:** `lp("hmmly-keys/wrap/v1") || lp("pkcs8") || lp(account) || header` where `header` is the 29 bytes below
(version, parameters and salt). Everything except nonce and ciphertext is therefore authenticated, and the blob is
bound to its account and its purpose.

## 4. Blob format
`hw1:` followed by standard base64 (RFC 4648, with padding, no whitespace, canonical) of:

| Bytes | Field |
|---|---|
| 1 | version, `0x01` |
| 4 | `m` (KiB), big-endian |
| 4 | `t`, big-endian |
| 4 | `p`, big-endian |
| 16 | salt |
| 12 | nonce |
| n+16 | AES-256-GCM ciphertext followed by the 16-byte tag |

A binary layout instead of JSON was chosen so the WASM needs no JSON parser, there is nothing to canonicalize and the
parser is trivially strict. The blob holds nothing beyond version, parameters, salt, nonce and ciphertext.

## 5. Operations and checks
- **wrap:** validate inputs, check parameters (current ones are used), refuse an all-zero salt or nonce, derive, encrypt, encode.
- **unwrap:** the blob string is at most 21,928 characters (`hw1:` plus the base64 of the longest valid blob), checked before any decoding, else `BAD_BLOB`. Base64 must be canonical (padding present, no whitespace, no non-zero trailing bits), else `BAD_BLOB`. The decoded length must be 58 to 16441 bytes (empty to 16384-byte plaintext), else `BAD_BLOB`; the version byte must be 1, else `BAD_BLOB`. Then **check parameters against floor and ceiling before any
  key derivation** (so a malicious server can neither downgrade nor exhaust memory), then derive and decrypt. A wrong
  password, export key, account, or any altered byte yields the single error `DECRYPT_FAILED`.
- **needs_rewrap:** a valid blob with `m < 131072` or `t < 3`; the application re-wraps at the next login.
- Errors carry stable codes only: `EMPTY_ACCOUNT`, `EMPTY_PASSWORD`, `EMPTY_KEY`, `KEY_TOO_LARGE`, `BAD_EXPORT_KEY`,
  `BAD_BLOB`, `PARAMS_BELOW_MINIMUM`, `PARAMS_ABOVE_MAXIMUM`, `DECRYPT_FAILED`, `RNG_FAILED`, `INPUT_TOO_LARGE`, `INTERNAL`
  (an internal step failed; never expected; the library never continues with a default key).
- **Parameter checks, exactly:** `PARAMS_BELOW_MINIMUM` if `m < 32768` or `t < 2` or `p < 1` (so `p = 0`); otherwise
  `PARAMS_ABOVE_MAXIMUM` if `m > 262144` or `t > 6` or `p > 1` (so `p >= 2`). The first matching rule wins.
- The floor is what is accepted forever: raising it later needs a client update.

## 6. Application requirements (not enforceable by the library)
1. **Atomic update on password change.** A new OPAQUE registration gives a NEW export key (even for the same password).
   The new blob (wrapped with the new key) and the new OPAQUE record must be stored in one atomic update; a state with
   a new record and an old blob, or the reverse, locks the user out.
2. **Unlock needs the export key as well as the password.** Keep it for the session (same exposure class as the
   unlocked private key) or run OPAQUE again at unlock. Import the unwrapped PKCS#8 into WebCrypto as non-extractable
   at once.
3. **Migration from the legacy PBKDF2 blob:** at login decrypt the old blob, wrap as `hw1`, unwrap and compare to the
   original (constant-time), store with a compare-and-set on the old blob version, re-download and unwrap the stored
   blob, and only then delete the old blob server-side (copies elsewhere stay attackable at the old strength).
4. After a successful migration never fall back to the legacy PBKDF2 blob for that account. A malicious server can replay an older legitimate `hw1` blob of the same registration (floor-level parameters); `needs_rewrap` repairs that at the next login.
5. Treat `DECRYPT_FAILED` as "wrong password" in the UI; treat `PARAMS_*` and `BAD_BLOB` as a tampered or unsupported blob.

## 7. Known-answer vectors
Common inputs: `private_key` = bytes `1..=138`; `export_key` = bytes `0..=63`; salt = bytes `16..=31`; nonce = bytes
`32..=43`; password `correct horse battery staple` unless noted; account `alice-id` unless noted.
The Argon2id output for W2 (password above, salt above, m=32768, t=2, p=1) is
`589d1c20e71e4a8265786398d4cbcebdc8939a2ef802d5709d6ff9b3283c78e9`.

| Id | Parameters | Variation | Blob |
|---|---|---|---|
| W1 | m=65536, t=3, p=1 (previous current; now below current) | as above | `hw1:AQABAAAAAAADAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKitRdDcMLn1kZKdaQZGJynTqGfPNJR0MRN5Q0vucd/GzWvUYDXtBhRuJDejjst3fWk2I4pCx8VAHhi186vW7KQchWnCYOiPc5//wpNbHjGNy3EU1ySPviTRc6cPuwXoK6nD2qbxfYC7XtXMVFIhroec/XaD9SK0fBqXNqrbVpgYM6cw14HdhzcPZKDx7d8Dm9G61LHrYHHhBuJzW` |
| W2 | m=32768, t=2, p=1 | as above | `hw1:AQAAgAAAAAACAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKisVR3ZKFp8cmwVVlbm2xLN6xpCAzDH96fK5biwpXJ3Pw2bwPwAY3HgmVfzLo8jFLBdSzEbqx6SrX0GkVPhon4vr78/W5z/g58IfZEOSTZ89mEVvTvnWvp3INR/UVjNwPJUxe1A8PCFYF4q6vIV9lVAm1u8GR8TCDGJcAXPejs5jkd5SsYknV+MVQOGRn123bwUxwMZ9WXjp6ZWD` |
| W3 | m=32768, t=2, p=1 | account `bob-id` | `hw1:AQAAgAAAAAACAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKisKNN1FINlIorDFpO+u9pGFoIpp2ob7h3gzVthpWYWeHJEjWjQwMMLkaeDwrMAAfS4y7QT65BqZ58iYqBdwcA0V+8mluo4LtJUJ7KkbbiGvo+1nBvq5dLjzkdfCI85Se1CTGa7bEmFuzAB+HxU+PW1bLFQjNKufFLnUtrtGOCH6H8IFzo83vpUXHk/zjxjnrDHAxM5jJknXR3hw` |
| W4 | m=32768, t=2, p=1 | password `another password` | `hw1:AQAAgAAAAAACAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKitKRqq9vpPbfRhbrRAOHnqt+8DzJe/OL0Chir9bLdfnagcQiMbSrdm2OUJ1Ded10IpQgklbRC74Ot4AsppwTJgkrR9aZ1JRpUBBrz4ux6rNhOf5zQQuyTFGt3EJG8oPX8Wl3WBzWaFHHf7PuGcKlyfLwAe6h9yvC4jeO8Mf+kA6L7/vFKuxpc7XzZA64ISIl3aP4Md4aSw6ZkvR` |
| W5 | m=32768, t=2, p=1 | export key = bytes `1..=64` | `hw1:AQAAgAAAAAACAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKiuUTX79FWGseaSZyGtLm90+1OKPVltY+i7er/cebLIi/9Z0sgeTm6hqP2L3fXZvSmhwZMZ+dCl+L+z9vJt2OuoUdD65iO8Bkcis2adV9lwp/qG+5yQyHTxyK+VLJgH7x/gtAYjO/ipIn+jwhT/t2jxyUQLpXvFGnz8MLAsiiFmjrgo+Rkz3Ow501N39X8MdFwN0tn8iVDNzn/B1` |
| W6 | m=32768, t=2, p=1 | password `pässwörd-日本`, account `zoë-ü` | `hw1:AQAAgAAAAAACAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKisBmxMhsLSi3joLIdto+FbKxNf2s+C5eRb+fmAgmQ6mEaQylTgMPmWeMobqNSDnG4pYmc5V63UAEQxpPHfFpQe5vmZJNPr9+9CRiDtA/4kG2lSAQneTTyf2F42M+RzmcAZU95z4HnlypxTlUSyuFVfwZa2Y6grsfpjlw1tBb8uVirn0yy2fF3X1ris+gM1Uy4FVJYOjVc+NUtLz` |
| W7 | m=131072, t=3, p=1 (current, 128 MiB) | as above | `hw1:AQACAAAAAAADAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKitnrSnPhVy6X2LZnsHc5CPVWrnIMqI+4EhdLcFOiZvktO64xpNz/IEUqkTa/iFQs1zyuKb+4s1ovhmoZdqVpnZZg8r1BesyKjB+sumXWr5NTr9dnS/XM2BJqtBkfgzwdctuX3GxRowfrZ/S4A6JPX4RxPuD28TcwpEkSEBa+MKTsPN0KD0FDUx8Lmg2eGWOGbeDnQqz8IZWKGmW` |

Primitive known-answer tests in the test suite: Argon2id (RFC 9106 section 5.3), HKDF-SHA256 (RFC 5869 test case 1),
AES-256-GCM (NIST test case 14), plus a cross-check of HKDF and AES-GCM against Node's WebCrypto (Argon2id is the one
piece Node lacks, so that test takes the Argon2 output of W2 from the table above).

Behaviour vectors: `unwrap(W2, ..., account="bob-id")` and `unwrap(W3, ..., account="alice-id")` give `DECRYPT_FAILED`
(account binding). Flipping any single byte of the decoded blob makes `unwrap(W2)` fail. A blob with `p = 0` (or `m < 32768`, or `t < 2`) gives `PARAMS_BELOW_MINIMUM`; with `p = 2` (or `m > 262144`, or `t > 6`) gives
`PARAMS_ABOVE_MAXIMUM`; both before any derivation. Length: a decoded blob of 57 or 16442 bytes (valid header, any filler) gives
`BAD_BLOB`; 58 or 16441 bytes reach decryption and give `DECRYPT_FAILED`. A multi-megabyte string gives `BAD_BLOB` without being decoded. A version byte other than 1 gives `BAD_BLOB`.
`needs_rewrap(W1)` and `needs_rewrap(W2)` are true (below the current parameters), `needs_rewrap(W7)` is false.

## 8. Notes for the reviewer
AES-GCM is not key-committing. We believe that is not exploitable here: a ciphertext that opens under several candidate
passwords needs each candidate's wrap key, which costs one Argon2id per candidate, the offline cost the design already
accepts. The reviewer should confirm. Salt is used both as the Argon2id salt and as the HKDF salt (different roles, random per wrap).

## 9. Exit criteria before the first tag
Spec review by hmmly-auth (done; its findings S1, S2, I1, I2, I3 are fixed here); a second independent implementation of the vectors written from this text (done twice: `second-impl-b1.py` by hmmly-auth and bbn's own); the fuzz and
tamper tests passing; calibration of login plus unlock time (done 2026-12-02 by the owner on a Redmi 25028RN03L, 4 GB RAM: registration and login with the 128 MiB parameters worked without problems; iOS Safari is **untested**, postponed by the owner because no iPhone is available, and is not a gate) (OPAQUE's own
Argon2id runs at login too, so the budget is the sum); a human cryptographic review remains welcome but is not a gate.
