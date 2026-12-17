//! Key fingerprints and key-change pins, as specified in `docs/design-b2.md`.
//!
//! Pure functions over bytes and strings: no storage, no randomness, no I/O. Applications keep the pin strings.
#![forbid(unsafe_code)]

pub mod seal;
pub mod wrap;

use sha2::{Digest, Sha256};
use std::fmt;

const FINGERPRINT_LABEL: &[u8] = b"hmmly-keys/fingerprint/v1";
const PIN_LABEL: &[u8] = b"hmmly-keys/pin/v1";
const PIN_PREFIX: &str = "hk1:";
const DIGITS: usize = 32;

/// Errors, with stable codes ([`Error::code`]) that applications map to messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// An account identifier was empty.
    EmptyAccount,
    /// A key was empty.
    EmptyKey,
    /// A stored pin string could not be parsed.
    BadPin,
    /// `mark_verified` was given a key other than the pinned one.
    KeyMismatch,
}

impl Error {
    /// The stable code: `EMPTY_ACCOUNT`, `EMPTY_KEY`, `BAD_PIN` or `KEY_MISMATCH`.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::EmptyAccount => "EMPTY_ACCOUNT",
            Self::EmptyKey => "EMPTY_KEY",
            Self::BadPin => "BAD_PIN",
            Self::KeyMismatch => "KEY_MISMATCH",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Error {}

/// One party: a stable account identifier and the key bytes exactly as the application holds them.
#[derive(Clone, Copy, Debug)]
pub struct KeyRef<'a> {
    /// Stable, never-reassigned, non-empty identifier (UTF-8).
    pub account: &'a str,
    /// Canonical key bytes (for example the 65-byte raw P-256 point). Hashed as given.
    pub key: &'a [u8],
}

/// A fingerprint (safety number) of a pair of parties.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    digest: [u8; 32],
}

impl Fingerprint {
    /// The SHA-256 digest the digits are derived from.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// 32 decimal digits in 8 groups of 4 separated by single spaces.
    #[must_use]
    pub fn digits(&self) -> String {
        // Big-endian 256-bit number modulo 10^32, by schoolbook long division on bytes.
        let mut number = [0u8; DIGITS];
        let mut rem: u128 = 0;
        // 10^32 < 2^107, so rem < 2^107; rem * 256 + byte < 2^115 fits in u128.
        for byte in self.digest {
            rem = (rem * 256 + u128::from(byte)) % MODULUS;
        }
        for slot in number.iter_mut().rev() {
            *slot = b'0' + (rem % 10) as u8; // a single decimal digit
            rem /= 10;
        }
        let mut out = String::with_capacity(DIGITS + DIGITS / 4 - 1);
        for (i, chunk) in number.chunks(4).enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.extend(chunk.iter().map(|&b| char::from(b)));
        }
        out
    }
}

const MODULUS: u128 = 10_u128.pow(32);

fn length_prefixed(hasher: &mut Sha256, data: &[u8]) {
    // Inputs over 4 GiB cannot occur in practice; saturate instead of panicking.
    hasher.update(u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes());
    hasher.update(data);
}

fn entry(party: KeyRef<'_>) -> Result<Vec<u8>, Error> {
    if party.account.is_empty() {
        return Err(Error::EmptyAccount);
    }
    if party.key.is_empty() {
        return Err(Error::EmptyKey);
    }
    let mut out = Vec::with_capacity(8 + party.account.len() + party.key.len());
    for part in [party.account.as_bytes(), party.key] {
        out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(out)
}

/// The fingerprint of two parties. Symmetric: `fingerprint(a, b) == fingerprint(b, a)`.
pub fn fingerprint(own: KeyRef<'_>, theirs: KeyRef<'_>) -> Result<Fingerprint, Error> {
    let (a, b) = (entry(own)?, entry(theirs)?);
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut hasher = Sha256::new();
    length_prefixed(&mut hasher, FINGERPRINT_LABEL);
    hasher.update(first);
    hasher.update(second);
    Ok(Fingerprint { digest: hasher.finalize().into() })
}

/// What [`observe`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observation {
    /// Nothing stored yet: store the returned pin.
    First,
    /// The stored pin matches the key.
    Same {
        /// Whether the stored pin was verified.
        verified: bool,
    },
    /// The key differs from the stored pin; the stored pin must stay as it is.
    Changed {
        /// Whether the stored pin had been verified (deserves a stronger warning).
        previous_verified: bool,
    },
}

fn pin_hash(viewer: &str, contact: &str, key: &[u8]) -> Result<[u8; 32], Error> {
    if viewer.is_empty() || contact.is_empty() {
        return Err(Error::EmptyAccount);
    }
    if key.is_empty() {
        return Err(Error::EmptyKey);
    }
    let mut hasher = Sha256::new();
    length_prefixed(&mut hasher, PIN_LABEL);
    length_prefixed(&mut hasher, viewer.as_bytes());
    length_prefixed(&mut hasher, contact.as_bytes());
    length_prefixed(&mut hasher, key);
    Ok(hasher.finalize().into())
}

fn encode_pin(hash: &[u8; 32], verified: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(PIN_PREFIX.len() + 64 + 2);
    out.push_str(PIN_PREFIX);
    for byte in hash {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 15)]));
    }
    out.push_str(if verified { ":v" } else { ":u" });
    out
}

/// Parse a stored pin into its hash (as 64 lowercase hex digits) and verified flag.
fn parse_pin(stored: &str) -> Result<(&str, bool), Error> {
    let rest = stored.strip_prefix(PIN_PREFIX).ok_or(Error::BadPin)?;
    let (hex, flag) = rest.split_once(':').ok_or(Error::BadPin)?;
    let verified = match flag {
        "v" => true,
        "u" => false,
        _ => return Err(Error::BadPin),
    };
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(Error::BadPin);
    }
    Ok((hex, verified))
}

fn matches(hex: &str, hash: &[u8; 32]) -> bool {
    encode_pin(hash, false)[PIN_PREFIX.len()..PIN_PREFIX.len() + 64] == *hex
}

/// Compare `key` with the stored pin. Returns the observation and, for [`Observation::First`] only, the pin to store.
pub fn observe(
    stored: Option<&str>,
    viewer: &str,
    contact: &str,
    key: &[u8],
) -> Result<(Observation, Option<String>), Error> {
    let hash = pin_hash(viewer, contact, key)?;
    let Some(stored) = stored else {
        return Ok((Observation::First, Some(encode_pin(&hash, false))));
    };
    let (hex, verified) = parse_pin(stored)?;
    Ok(if matches(hex, &hash) {
        (Observation::Same { verified }, None)
    } else {
        (Observation::Changed { previous_verified: verified }, None)
    })
}

/// The pin for a key the user explicitly accepted (unverified).
pub fn accept_change(viewer: &str, contact: &str, key: &[u8]) -> Result<String, Error> {
    Ok(encode_pin(&pin_hash(viewer, contact, key)?, false))
}

/// The verified pin, only if `key` is the currently pinned key.
pub fn mark_verified(stored: &str, viewer: &str, contact: &str, key: &[u8]) -> Result<String, Error> {
    let hash = pin_hash(viewer, contact, key)?;
    let (hex, _) = parse_pin(stored)?;
    if matches(hex, &hash) { Ok(encode_pin(&hash, true)) } else { Err(Error::KeyMismatch) }
}
