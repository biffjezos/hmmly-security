//! Password-wrapped private key, format `hw1`, as specified in `docs/design-b1.md`.
//!
//! `wrap` generates salt and nonce from the OS RNG. Caller-supplied randomness exists only behind the
//! `deterministic` feature, for known-answer vectors.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params as Argon2Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hkdf::Hkdf;
use sha2::Sha256;
use std::fmt;
use zeroize::Zeroizing;

const LABEL: &[u8] = b"hmmly-keys/wrap/v1";
const PURPOSE: &[u8] = b"pkcs8";
const PREFIX: &str = "hw1:";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 1 + 4 + 4 + 4 + SALT_LEN;
/// Length of an OPAQUE export key (64 bytes), the only length accepted.
pub const EXPORT_KEY_LEN: usize = 64;
/// Largest private key accepted, in bytes (a PKCS#8 P-256 key is about 138).
pub const MAX_PLAINTEXT: usize = 16 * 1024;
/// Longest account identifier accepted, in bytes.
pub const MAX_ACCOUNT: usize = 1024;
/// Longest password accepted, in bytes.
pub const MAX_PASSWORD: usize = 4096;
const MAX_RAW: usize = HEADER_LEN + NONCE_LEN + TAG_LEN + MAX_PLAINTEXT;
const MIN_RAW: usize = HEADER_LEN + NONCE_LEN + TAG_LEN + 1;
/// Longest blob string: `hw1:` plus the base64 of the longest valid blob. Checked before any decoding.
const MAX_BLOB_STR: usize = PREFIX.len() + MAX_RAW.div_ceil(3) * 4;

/// Argon2id parameters: memory in KiB, passes, lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Memory in KiB.
    pub m: u32,
    /// Passes.
    pub t: u32,
    /// Lanes (always 1 in v1).
    pub p: u32,
}

/// The parameters new blobs are written with.
pub const CURRENT: Params = Params { m: 131_072, t: 3, p: 1 };
/// The weakest parameters ever accepted (downgrade floor).
pub const FLOOR: Params = Params { m: 32_768, t: 2, p: 1 };
/// The strongest parameters accepted (resource-exhaustion ceiling).
pub const CEILING: Params = Params { m: 262_144, t: 6, p: 1 };

/// Errors with stable codes ([`Error::code`]). They never carry data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The account identifier was empty.
    EmptyAccount,
    /// The password was empty.
    EmptyPassword,
    /// The private key was empty.
    EmptyKey,
    /// The private key exceeds [`MAX_PLAINTEXT`].
    KeyTooLarge,
    /// The export key is not exactly [`EXPORT_KEY_LEN`] bytes.
    BadExportKey,
    /// The blob is malformed or has an unknown version.
    BadBlob,
    /// The blob's parameters are weaker than [`FLOOR`] (a possible downgrade).
    ParamsBelowMinimum,
    /// The blob's parameters exceed [`CEILING`].
    ParamsAboveMaximum,
    /// Wrong password, export key or account, or the blob was altered. Deliberately indistinguishable.
    DecryptFailed,
    /// The operating system's random source failed (or returned all zeros).
    RngFailed,
    /// The account or password is longer than [`MAX_ACCOUNT`] or [`MAX_PASSWORD`].
    InputTooLarge,
    /// An internal step failed that cannot fail for valid inputs (for example memory allocation). Never fail open.
    Internal,
}

impl Error {
    /// The stable code, for example `DECRYPT_FAILED`.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::EmptyAccount => "EMPTY_ACCOUNT",
            Self::EmptyPassword => "EMPTY_PASSWORD",
            Self::EmptyKey => "EMPTY_KEY",
            Self::KeyTooLarge => "KEY_TOO_LARGE",
            Self::BadExportKey => "BAD_EXPORT_KEY",
            Self::BadBlob => "BAD_BLOB",
            Self::ParamsBelowMinimum => "PARAMS_BELOW_MINIMUM",
            Self::ParamsAboveMaximum => "PARAMS_ABOVE_MAXIMUM",
            Self::DecryptFailed => "DECRYPT_FAILED",
            Self::RngFailed => "RNG_FAILED",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::Internal => "INTERNAL",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Error {}

fn lp(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(data);
}

fn check_params(p: Params) -> Result<(), Error> {
    if p.m < FLOOR.m || p.t < FLOOR.t || p.p < FLOOR.p {
        Err(Error::ParamsBelowMinimum)
    } else if p.m > CEILING.m || p.t > CEILING.t || p.p > CEILING.p {
        Err(Error::ParamsAboveMaximum)
    } else {
        Ok(())
    }
}

fn check_inputs(password: &[u8], export_key: &[u8], account: &str) -> Result<(), Error> {
    if account.is_empty() {
        return Err(Error::EmptyAccount);
    }
    if password.is_empty() {
        return Err(Error::EmptyPassword);
    }
    if account.len() > MAX_ACCOUNT || password.len() > MAX_PASSWORD {
        return Err(Error::InputTooLarge);
    }
    if export_key.len() != EXPORT_KEY_LEN {
        return Err(Error::BadExportKey);
    }
    Ok(())
}

/// Argon2id (version 0x13) of the password, 32 bytes.
fn argon2id(password: &[u8], salt: &[u8], p: Params) -> Result<Zeroizing<[u8; 32]>, Error> {
    let params = Argon2Params::new(p.m, p.t, p.p, Some(32)).map_err(|_| Error::Internal)?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|_| Error::Internal)?;
    Ok(out)
}

/// HKDF-SHA256 with salt = blob salt, ikm = lp(argon2 output) || lp(export key), info = lp(label) || lp(account).
fn wrap_key(argon_out: &[u8], export_key: &[u8], salt: &[u8], account: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(8 + argon_out.len() + export_key.len()));
    lp(&mut ikm, argon_out);
    lp(&mut ikm, export_key);
    let mut info = Vec::new();
    lp(&mut info, LABEL);
    lp(&mut info, account.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    // 32 bytes is far below HKDF-SHA256's output limit, but a failure must never leave an all-zero key in use.
    Hkdf::<Sha256>::new(Some(salt), &ikm).expand(&info, key.as_mut()).map_err(|_| Error::Internal)?;
    Ok(key)
}

/// `lp(label) || lp("pkcs8") || lp(account) || header` (header = version, m, t, p, salt).
fn aad(account: &str, header: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    lp(&mut out, LABEL);
    lp(&mut out, PURPOSE);
    lp(&mut out, account.as_bytes());
    out.extend_from_slice(header);
    out
}

fn seal(
    private_key: &[u8],
    password: &[u8],
    export_key: &[u8],
    account: &str,
    params: Params,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<String, Error> {
    check_inputs(password, export_key, account)?;
    check_params(params)?;
    if private_key.is_empty() {
        return Err(Error::EmptyKey);
    }
    if private_key.len() > MAX_PLAINTEXT {
        return Err(Error::KeyTooLarge);
    }
    if salt == [0; SALT_LEN] || nonce == [0; NONCE_LEN] {
        return Err(Error::RngFailed);
    }
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.push(VERSION);
    for n in [params.m, params.t, params.p] {
        header.extend_from_slice(&n.to_be_bytes());
    }
    header.extend_from_slice(&salt);
    let key = wrap_key(argon2id(password, &salt, params)?.as_ref(), export_key, &salt, account)?;
    let cipher = Aes256Gcm::new(key.as_ref().into());
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: private_key, aad: &aad(account, &header) })
        .map_err(|_| Error::DecryptFailed)?;
    let mut blob = header;
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok(format!("{PREFIX}{}", STANDARD.encode(blob)))
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).map_err(|_| Error::RngFailed)?;
    Ok(out)
}

/// Wrap a private key (PKCS#8 bytes) with the password and the OPAQUE export key, bound to `account`.
/// Salt and nonce come from the OS RNG. Returns the blob string (`hw1:` + base64).
pub fn wrap(private_key: &[u8], password: &[u8], export_key: &[u8], account: &str) -> Result<String, Error> {
    seal(private_key, password, export_key, account, CURRENT, random()?, random()?)
}

/// Like [`wrap`] with caller-supplied parameters, salt and nonce. For known-answer vectors only.
#[cfg(feature = "deterministic")]
pub fn wrap_with(
    private_key: &[u8],
    password: &[u8],
    export_key: &[u8],
    account: &str,
    params: Params,
    salt: [u8; 16],
    nonce: [u8; 12],
) -> Result<String, Error> {
    seal(private_key, password, export_key, account, params, salt, nonce)
}

struct Parsed<'a> {
    params: Params,
    header: &'a [u8],
    salt: &'a [u8],
    nonce: &'a [u8],
    ciphertext: &'a [u8],
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn parse(raw: &[u8]) -> Result<Parsed<'_>, Error> {
    if !(MIN_RAW..=MAX_RAW).contains(&raw.len()) {
        return Err(Error::BadBlob);
    }
    if raw[0] != VERSION {
        return Err(Error::BadBlob);
    }
    let params = Params { m: be32(&raw[1..5]), t: be32(&raw[5..9]), p: be32(&raw[9..13]) };
    check_params(params)?;
    Ok(Parsed {
        params,
        header: &raw[..HEADER_LEN],
        salt: &raw[13..HEADER_LEN],
        nonce: &raw[HEADER_LEN..HEADER_LEN + NONCE_LEN],
        ciphertext: &raw[HEADER_LEN + NONCE_LEN..],
    })
}

fn decode(blob: &str) -> Result<Vec<u8>, Error> {
    // Bound the string before decoding so a hostile server cannot make the client allocate a huge buffer.
    if blob.len() > MAX_BLOB_STR {
        return Err(Error::BadBlob);
    }
    STANDARD.decode(blob.strip_prefix(PREFIX).ok_or(Error::BadBlob)?).map_err(|_| Error::BadBlob)
}

/// Unwrap a blob. Parameters outside [`FLOOR`]..=[`CEILING`] are refused before any work is done.
/// Any wrong input or altered blob gives [`Error::DecryptFailed`].
pub fn unwrap(blob: &str, password: &[u8], export_key: &[u8], account: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let raw = decode(blob)?;
    let parsed = parse(&raw)?;
    check_inputs(password, export_key, account)?;
    let key = wrap_key(argon2id(password, parsed.salt, parsed.params)?.as_ref(), export_key, parsed.salt, account)?;
    Aes256Gcm::new(key.as_ref().into())
        .decrypt(Nonce::from_slice(parsed.nonce), Payload { msg: parsed.ciphertext, aad: &aad(account, parsed.header) })
        .map(Zeroizing::new)
        .map_err(|_| Error::DecryptFailed)
}

/// Whether the blob is valid but written with weaker parameters than [`CURRENT`], so it should be re-wrapped.
pub fn needs_rewrap(blob: &str) -> Result<bool, Error> {
    let raw = decode(blob)?;
    let p = parse(&raw)?.params;
    Ok(p.m < CURRENT.m || p.t < CURRENT.t)
}

#[cfg(test)]
mod primitives {
    //! Known-answer tests of the primitives against their published vectors.
    use super::*;

    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let mut okm = [0u8; 42];
        Hkdf::<Sha256>::new(Some(&salt), &ikm).expand(&info, &mut okm).unwrap();
        assert_eq!(
            okm.iter().fold(String::new(), |a, b| a + &format!("{b:02x}")),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn gcm_nist_case14() {
        let cipher = Aes256Gcm::new((&[0u8; 32]).into());
        let out = cipher.encrypt(Nonce::from_slice(&[0u8; 12]), [0u8; 16].as_slice()).unwrap();
        assert_eq!(
            out.iter().fold(String::new(), |a, b| a + &format!("{b:02x}")),
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
        );
    }

    #[test]
    fn argon2id_rfc9106() {
        // RFC 9106 section 5.3: password 32x01, salt 16x02, secret 8x03, associated data 12x04.
        let ad = argon2::AssociatedData::new(&[4u8; 12]).unwrap();
        let params =
            argon2::ParamsBuilder::new().m_cost(32).t_cost(3).p_cost(4).data(ad).output_len(32).build().unwrap();
        let argon = Argon2::new_with_secret(&[3u8; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
        let mut out = [0u8; 32];
        argon.hash_password_into(&[1u8; 32], &[2u8; 16], &mut out).unwrap();
        assert_eq!(
            out.iter().fold(String::new(), |a, b| a + &format!("{b:02x}")),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }
}
