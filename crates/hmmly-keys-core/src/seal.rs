//! Sealed box: public-key encryption to a P-256 key, as specified in `docs/design-seal.md`.
//!
//! This is HPKE (RFC 9180) single-shot encryption in base mode with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and
//! AES-256-GCM. The `info` string is `lp("hmmly-keys/seal/v1") || lp(context)`; the HPKE AAD is empty. A fresh
//! ephemeral key is generated from the OS RNG for every seal; the AES key and nonce are derived, never chosen.
//! Output: `0x01 || enc (65-byte uncompressed point) || ciphertext || tag`.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use p256::{PublicKey, SecretKey};
use sha2::Sha256;
use std::fmt;
use zeroize::Zeroizing;

const LABEL: &[u8] = b"hmmly-keys/seal/v1";
const SEAL_KEY_LABEL: &[u8] = b"hmmly-keys/seal-key/v1";
const VERSION: u8 = 1;
const POINT_LEN: usize = 65;
const TAG_LEN: usize = 16;
/// Largest plaintext accepted, in bytes (8 MiB).
pub const MAX_PLAINTEXT: usize = 8 * 1024 * 1024;
/// Longest context accepted, in bytes.
pub const MAX_CONTEXT: usize = 1024;
const KEM_ID: [u8; 2] = [0x00, 0x10]; // DHKEM(P-256, HKDF-SHA256)
const KDF_ID: [u8; 2] = [0x00, 0x01]; // HKDF-SHA256
const AEAD_ID: [u8; 2] = [0x00, 0x02]; // AES-256-GCM
const NK: usize = 32;
const NN: usize = 12;

/// Errors with stable codes ([`Error::code`]). They never carry data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The recipient public key is not a valid uncompressed P-256 point (65 bytes, prefix `0x04`, on the curve).
    BadPublicKey,
    /// The private key is not a valid P-256 PKCS#8 key.
    BadPrivateKey,
    /// The sealed data is malformed: too short or long, wrong version, or an invalid ephemeral public key.
    BadSealed,
    /// Wrong key, wrong context, or the sealed data was altered. Deliberately indistinguishable.
    DecryptFailed,
    /// The plaintext exceeds [`MAX_PLAINTEXT`], or the context or label exceeds [`MAX_CONTEXT`] bytes.
    TooLarge,
    /// The context is empty (a context is mandatory: it is the domain separation).
    EmptyContext,
    /// The label for [`derive_sealing_keypair`] is empty.
    EmptyLabel,
    /// The operating system's random source failed.
    RngFailed,
    /// An internal step failed that cannot fail for valid inputs. Never fails open.
    Internal,
}

impl Error {
    /// The stable code, for example `DECRYPT_FAILED`.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::BadPublicKey => "BAD_PUBLIC_KEY",
            Self::BadPrivateKey => "BAD_PRIVATE_KEY",
            Self::BadSealed => "BAD_SEALED",
            Self::DecryptFailed => "DECRYPT_FAILED",
            Self::TooLarge => "TOO_LARGE",
            Self::EmptyContext => "EMPTY_CONTEXT",
            Self::EmptyLabel => "EMPTY_LABEL",
            Self::RngFailed => "RNG_FAILED",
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

fn suite_kem() -> Vec<u8> {
    [b"KEM".as_slice(), &KEM_ID].concat()
}

fn suite() -> Vec<u8> {
    [b"HPKE".as_slice(), &KEM_ID, &KDF_ID, &AEAD_ID].concat()
}

/// RFC 9180 `LabeledExtract`: the PRK, both as bytes and as an HKDF expander.
fn labeled_extract(suite_id: &[u8], salt: Option<&[u8]>, label: &[u8], ikm: &[u8]) -> ([u8; 32], Hkdf<Sha256>) {
    let labeled_ikm = Zeroizing::new([b"HPKE-v1".as_slice(), suite_id, label, ikm].concat());
    let (prk, expander) = Hkdf::<Sha256>::extract(salt, &labeled_ikm);
    (prk.into(), expander)
}

/// RFC 9180 `LabeledExpand` into `out`.
fn labeled_expand(prk: &Hkdf<Sha256>, suite_id: &[u8], label: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let length = u16::try_from(out.len()).map_err(|_| Error::Internal)?;
    let labeled_info = [&length.to_be_bytes()[..], b"HPKE-v1", suite_id, label, info].concat();
    prk.expand(&labeled_info, out).map_err(|_| Error::Internal)
}

/// RFC 9180 `ExtractAndExpand` for DHKEM(P-256, HKDF-SHA256): the 32-byte KEM shared secret.
fn shared_secret(dh: &[u8], enc: &[u8], recipient_public: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let suite_id = suite_kem();
    let (_, prk) = labeled_extract(&suite_id, None, b"eae_prk", dh);
    let kem_context = [enc, recipient_public].concat();
    let mut secret = Zeroizing::new([0u8; 32]);
    labeled_expand(&prk, &suite_id, b"shared_secret", &kem_context, secret.as_mut())?;
    Ok(secret)
}

/// RFC 9180 `KeySchedule` in base mode (empty `psk` and `psk_id`): the AES-256-GCM key and base nonce.
type KeyAndNonce = (Zeroizing<[u8; NK]>, Zeroizing<[u8; NN]>);

fn key_schedule(secret: &[u8], info: &[u8]) -> Result<KeyAndNonce, Error> {
    let suite_id = suite();
    let (psk_id_hash, _) = labeled_extract(&suite_id, None, b"psk_id_hash", b"");
    let (info_hash, _) = labeled_extract(&suite_id, None, b"info_hash", info);
    let context = [&[0u8][..], &psk_id_hash, &info_hash].concat(); // mode 0 = base
    let (_, prk) = labeled_extract(&suite_id, Some(secret), b"secret", b"");
    let mut key = Zeroizing::new([0u8; NK]);
    let mut nonce = Zeroizing::new([0u8; NN]);
    labeled_expand(&prk, &suite_id, b"key", &context, key.as_mut())?;
    labeled_expand(&prk, &suite_id, b"base_nonce", &context, nonce.as_mut())?;
    Ok((key, nonce))
}

/// `lp(label) || lp(context)`: the HPKE `info` of every seal.
fn info(context: &[u8]) -> Result<Vec<u8>, Error> {
    if context.is_empty() {
        return Err(Error::EmptyContext);
    }
    if context.len() > MAX_CONTEXT {
        return Err(Error::TooLarge);
    }
    let mut out = Vec::with_capacity(8 + LABEL.len() + context.len());
    for part in [LABEL, context] {
        out.extend_from_slice(&u32::try_from(part.len()).map_err(|_| Error::Internal)?.to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(out)
}

fn public_bytes(key: &PublicKey) -> Result<[u8; POINT_LEN], Error> {
    key.to_encoded_point(false).as_bytes().try_into().map_err(|_| Error::Internal)
}

/// Parse an uncompressed P-256 point (exactly 65 bytes, prefix `0x04`); the curve check rejects points off the curve.
fn parse_public(bytes: &[u8]) -> Option<PublicKey> {
    if bytes.len() != POINT_LEN || bytes[0] != 0x04 {
        return None;
    }
    PublicKey::from_sec1_bytes(bytes).ok()
}

fn dh(secret: &SecretKey, public: &PublicKey) -> Zeroizing<Vec<u8>> {
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
    Zeroizing::new(shared.raw_secret_bytes().to_vec())
}

fn random_secret() -> Result<SecretKey, Error> {
    for _ in 0..64 {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(bytes.as_mut()).map_err(|_| Error::RngFailed)?;
        if let Ok(key) = SecretKey::from_slice(bytes.as_ref()) {
            return Ok(key); // a zero or out-of-range scalar is rejected and redrawn
        }
    }
    Err(Error::RngFailed)
}

/// HPKE `SealBase` with a given ephemeral secret: returns `enc || ciphertext || tag`.
fn seal_base(
    recipient: &PublicKey,
    ephemeral: &SecretKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let enc = public_bytes(&ephemeral.public_key())?;
    let secret = shared_secret(&dh(ephemeral, recipient), &enc, &public_bytes(recipient)?)?;
    let (key, nonce) = key_schedule(secret.as_ref(), info)?;
    let ciphertext = Aes256Gcm::new(key.as_ref().into())
        .encrypt(Nonce::from_slice(nonce.as_ref()), Payload { msg: plaintext, aad })
        .map_err(|_| Error::Internal)?;
    Ok([enc.as_slice(), &ciphertext].concat())
}

/// HPKE `OpenBase`: `enc` is the 65-byte ephemeral public key, `ciphertext` includes the tag.
fn open_base(
    recipient: &SecretKey,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let ephemeral = parse_public(enc).ok_or(Error::BadSealed)?;
    let recipient_public = public_bytes(&recipient.public_key())?;
    let secret = shared_secret(&dh(recipient, &ephemeral), enc, &recipient_public)?;
    let (key, nonce) = key_schedule(secret.as_ref(), info)?;
    Aes256Gcm::new(key.as_ref().into())
        .decrypt(Nonce::from_slice(nonce.as_ref()), Payload { msg: ciphertext, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::DecryptFailed)
}

fn seal_with(
    recipient_public: &[u8],
    plaintext: &[u8],
    context: &[u8],
    ephemeral: &SecretKey,
) -> Result<Vec<u8>, Error> {
    let info = info(context)?;
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::TooLarge);
    }
    let recipient = parse_public(recipient_public).ok_or(Error::BadPublicKey)?;
    let body = seal_base(&recipient, ephemeral, &info, b"", plaintext)?;
    Ok([&[VERSION][..], &body].concat())
}

/// Generate a P-256 keypair: the private key as PKCS#8 bytes (importable by `WebCrypto`) and the public key as the
/// raw 65-byte uncompressed point.
pub fn generate_keypair() -> Result<(Zeroizing<Vec<u8>>, [u8; POINT_LEN]), Error> {
    let secret = random_secret()?;
    let pkcs8 = secret.to_pkcs8_der().map_err(|_| Error::Internal)?;
    Ok((Zeroizing::new(pkcs8.as_bytes().to_vec()), public_bytes(&secret.public_key())?))
}

fn derive_sealing(
    account_private_pkcs8: &[u8],
    label: &[u8],
    skip: u8,
) -> Result<(Zeroizing<Vec<u8>>, [u8; POINT_LEN]), Error> {
    if label.is_empty() {
        return Err(Error::EmptyLabel);
    }
    if label.len() > MAX_CONTEXT {
        return Err(Error::TooLarge);
    }
    let account = SecretKey::from_pkcs8_der(account_private_pkcs8).map_err(|_| Error::BadPrivateKey)?;
    let scalar = Zeroizing::new(account.to_bytes());
    let (_, prk) = Hkdf::<Sha256>::extract(None, scalar.as_ref());
    let mut base = Vec::with_capacity(9 + SEAL_KEY_LABEL.len() + label.len());
    for part in [SEAL_KEY_LABEL, label] {
        base.extend_from_slice(&u32::try_from(part.len()).map_err(|_| Error::Internal)?.to_be_bytes());
        base.extend_from_slice(part);
    }
    let mut to_skip = skip;
    for counter in 0..=255u8 {
        let mut candidate = Zeroizing::new([0u8; 32]);
        let info = [base.as_slice(), &[counter]].concat();
        prk.expand(&info, candidate.as_mut()).map_err(|_| Error::Internal)?;
        let Ok(secret) = SecretKey::from_slice(candidate.as_ref()) else { continue }; // zero or >= n: next counter
        if to_skip > 0 {
            to_skip -= 1; // test hook: treat this valid candidate as invalid
            continue;
        }
        let pkcs8 = secret.to_pkcs8_der().map_err(|_| Error::Internal)?;
        return Ok((Zeroizing::new(pkcs8.as_bytes().to_vec()), public_bytes(&secret.public_key())?));
    }
    Err(Error::Internal)
}

/// Derive a sealing keypair from the account's P-256 private key (PKCS#8) and a caller `label`, deterministically.
/// Seal to the derived key, never to the account key itself, so one static key does not serve two protocols.
/// The derivation is one-way: the derived key reveals nothing about the account key. Different labels give
/// independent keys. Returns the derived private key as PKCS#8 and the raw 65-byte public key.
pub fn derive_sealing_keypair(
    account_private_pkcs8: &[u8],
    label: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, [u8; POINT_LEN]), Error> {
    derive_sealing(account_private_pkcs8, label, 0)
}

/// [`derive_sealing_keypair`] that treats the first `skip` valid candidates as invalid, to exercise the retry path
/// (a candidate that is zero or at least the group order, probability 2^-32, cannot be produced naturally).
/// For known-answer vectors only.
#[cfg(feature = "deterministic")]
pub fn derive_sealing_keypair_skipping(
    account_private_pkcs8: &[u8],
    label: &[u8],
    skip: u8,
) -> Result<(Zeroizing<Vec<u8>>, [u8; POINT_LEN]), Error> {
    derive_sealing(account_private_pkcs8, label, skip)
}

/// Seal `plaintext` to a recipient's raw 65-byte P-256 public key, bound to `context`. A fresh ephemeral key is drawn
/// from the OS RNG. Anyone holding the public key can seal: the sender is not authenticated.
pub fn seal(recipient_public: &[u8], plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
    seal_with(recipient_public, plaintext, context, &random_secret()?)
}

/// [`seal`] with a caller-supplied ephemeral secret (32 bytes, big-endian scalar). For known-answer vectors only.
#[cfg(feature = "deterministic")]
pub fn seal_with_ephemeral(
    recipient_public: &[u8],
    plaintext: &[u8],
    context: &[u8],
    ephemeral_secret: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    seal_with(
        recipient_public,
        plaintext,
        context,
        &SecretKey::from_slice(ephemeral_secret).map_err(|_| Error::RngFailed)?,
    )
}

/// Open sealed data with the recipient's P-256 private key (PKCS#8 bytes) and the same `context`.
pub fn open(recipient_private_pkcs8: &[u8], sealed: &[u8], context: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let info = info(context)?;
    if sealed.len() < 1 + POINT_LEN + TAG_LEN
        || sealed.len() > 1 + POINT_LEN + MAX_PLAINTEXT + TAG_LEN
        || sealed[0] != VERSION
    {
        return Err(Error::BadSealed);
    }
    let recipient = SecretKey::from_pkcs8_der(recipient_private_pkcs8).map_err(|_| Error::BadPrivateKey)?;
    open_base(&recipient, &sealed[1..=POINT_LEN], &info, b"", &sealed[1 + POINT_LEN..])
}

#[cfg(test)]
mod rfc9180 {
    //! The implementation against the official RFC 9180 / CFRG test vector for DHKEM(P-256, HKDF-SHA256),
    //! HKDF-SHA256, AES-256-GCM in base mode.
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn official_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/hpke-p256-aes256gcm-rfc9180.json")).unwrap();
        let get = |k: &str| hex(v[k].as_str().unwrap());
        let (info, sk_r, sk_e, pk_r, enc) = (get("info"), get("skRm"), get("skEm"), get("pkRm"), get("enc"));
        let sk_e = SecretKey::from_slice(&sk_e).unwrap();
        let sk_r = SecretKey::from_slice(&sk_r).unwrap();
        let recipient = parse_public(&pk_r).unwrap();
        assert_eq!(public_bytes(&sk_r.public_key()).unwrap().as_slice(), pk_r.as_slice());
        // Intermediate values of the key schedule.
        let secret = shared_secret(&dh(&sk_e, &recipient), &enc, &pk_r).unwrap();
        assert_eq!(secret.as_slice(), get("shared_secret").as_slice());
        let (key, nonce) = key_schedule(secret.as_ref(), &info).unwrap();
        assert_eq!(key.as_slice(), get("key").as_slice());
        assert_eq!(nonce.as_slice(), get("base_nonce").as_slice());
        // The first encryption (sequence number 0 uses the base nonce unchanged) seals and opens.
        let e0 = &v["encryptions"][0];
        let (aad, pt, ct) =
            (hex(e0["aad"].as_str().unwrap()), hex(e0["pt"].as_str().unwrap()), hex(e0["ct"].as_str().unwrap()));
        let sealed = seal_base(&recipient, &sk_e, &info, &aad, &pt).unwrap();
        assert_eq!(&sealed[..POINT_LEN], enc.as_slice());
        assert_eq!(&sealed[POINT_LEN..], ct.as_slice());
        assert_eq!(open_base(&sk_r, &enc, &info, &aad, &ct).unwrap().as_slice(), pt.as_slice());
    }
}
