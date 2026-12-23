//! Browser client for hmmly-keys part B2. Storage stays in JavaScript; every export is a pure function.
//! Errors are thrown as the exact strings `EMPTY_ACCOUNT`, `EMPTY_KEY`, `BAD_PIN` and `KEY_MISMATCH`.
#![forbid(unsafe_code)]

use hmmly_keys_core::{Error, KeyRef, Observation};
use js_sys::{Object, Reflect};
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

fn thrown(error: Error) -> JsValue {
    JsValue::from_str(error.code())
}

/// The fingerprint digits (8 groups of 4) for the pair. Pass raw key bytes, not base64 text.
#[wasm_bindgen]
pub fn fingerprint(
    own_account: &str,
    own_key: &[u8],
    their_account: &str,
    their_key: &[u8],
) -> Result<String, JsValue> {
    hmmly_keys_core::fingerprint(
        KeyRef { account: own_account, key: own_key },
        KeyRef { account: their_account, key: their_key },
    )
    .map(|f| f.digits())
    .map_err(thrown)
}

/// Compare a contact's key with the stored pin (`null` if none). Returns
/// `{ outcome: "first" | "same" | "changed", verified, pin }`; `pin` is set only for `first` (store it).
/// For `changed`, `verified` says whether the stored pin had been verified. Never overwrites a stored pin.
#[expect(
    clippy::needless_pass_by_value,
    reason = "wasm-bindgen cannot take `Option<&str>`, so the stored pin arrives owned"
)]
#[wasm_bindgen]
pub fn observe_key(stored: Option<String>, viewer: &str, contact: &str, key: &[u8]) -> Result<JsValue, JsValue> {
    let (observation, pin) = hmmly_keys_core::observe(stored.as_deref(), viewer, contact, key).map_err(thrown)?;
    let (outcome, verified) = match observation {
        Observation::First => ("first", false),
        Observation::Same { verified } => ("same", verified),
        Observation::Changed { previous_verified } => ("changed", previous_verified),
    };
    let result = Object::new();
    Reflect::set(&result, &"outcome".into(), &outcome.into())?;
    Reflect::set(&result, &"verified".into(), &verified.into())?;
    Reflect::set(&result, &"pin".into(), &pin.map_or(JsValue::NULL, JsValue::from))?;
    Ok(result.into())
}

/// The pin to store after the user explicitly accepted a changed key (unverified again).
#[wasm_bindgen]
pub fn accept_key_change(viewer: &str, contact: &str, key: &[u8]) -> Result<String, JsValue> {
    hmmly_keys_core::accept_change(viewer, contact, key).map_err(thrown)
}

/// The verified pin. Throws `KEY_MISMATCH` unless `key` is the currently pinned key, `BAD_PIN` for a malformed pin.
#[wasm_bindgen]
pub fn mark_key_verified(stored: &str, viewer: &str, contact: &str, key: &[u8]) -> Result<String, JsValue> {
    hmmly_keys_core::mark_verified(stored, viewer, contact, key).map_err(thrown)
}

fn thrown_wrap(error: hmmly_keys_core::wrap::Error) -> JsValue {
    JsValue::from_str(error.code())
}

/// Wrap a private key (PKCS#8 bytes) with the password (UTF-8 bytes) and the 64-byte OPAQUE export key, bound to
/// `account`. Salt and nonce are generated inside from the OS RNG. Returns the blob string (`hw1:` + base64).
/// `private_key`, `password` and `export_key` are overwritten with zeros before the call returns, also on error
/// (both the copy inside the WASM memory and the caller's `Uint8Array`); pass copies to keep them.
/// Throws `EMPTY_ACCOUNT`, `EMPTY_PASSWORD`, `EMPTY_KEY`, `KEY_TOO_LARGE`, `BAD_EXPORT_KEY` or `RNG_FAILED`.
#[wasm_bindgen]
pub fn wrap_private_key(
    private_key: &mut [u8],
    password: &mut [u8],
    export_key: &mut [u8],
    account: &str,
) -> Result<String, JsValue> {
    let result = hmmly_keys_core::wrap::wrap(private_key, password, export_key, account);
    private_key.zeroize();
    password.zeroize();
    export_key.zeroize();
    result.map_err(thrown_wrap)
}

/// Unwrap a blob. This is also the unlock call: it needs no earlier call and keeps no state. `password` and
/// `export_key` are overwritten with zeros before the call returns, also on error (the copy inside the WASM memory
/// and the caller's `Uint8Array`). The returned PKCS#8 bytes are the caller's to import and wipe; one freed copy
/// stays in the WASM memory until it is overwritten. Throws `BAD_BLOB`, `PARAMS_BELOW_MINIMUM` or `PARAMS_ABOVE_MAXIMUM` (before any key derivation),
/// the input errors above, or `DECRYPT_FAILED` for a wrong password, export key or account or an altered blob.
#[wasm_bindgen]
pub fn unwrap_private_key(
    blob: &str,
    password: &mut [u8],
    export_key: &mut [u8],
    account: &str,
) -> Result<Vec<u8>, JsValue> {
    let result = hmmly_keys_core::wrap::unwrap(blob, password, export_key, account);
    password.zeroize();
    export_key.zeroize();
    result.map(|key| key.to_vec()).map_err(thrown_wrap)
}

/// Whether a valid blob uses weaker parameters than the current ones and should be re-wrapped at the next login.
/// Throws the same blob errors as `unwrap_private_key`.
#[wasm_bindgen]
pub fn blob_needs_rewrap(blob: &str) -> Result<bool, JsValue> {
    hmmly_keys_core::wrap::needs_rewrap(blob).map_err(thrown_wrap)
}

fn thrown_seal(error: hmmly_keys_core::seal::Error) -> JsValue {
    JsValue::from_str(error.code())
}

/// Generate a P-256 sealing keypair: `{ privateKey: Uint8Array (PKCS#8), publicKey: Uint8Array (raw, 65 bytes) }`.
/// The private key is plain bytes in JavaScript memory, which cannot be wiped: services that must hold a key
/// only in RAM should use the native Rust API.
#[wasm_bindgen]
pub fn generate_sealing_keypair() -> Result<JsValue, JsValue> {
    let (private_key, public_key) = hmmly_keys_core::seal::generate_keypair().map_err(thrown_seal)?;
    let result = Object::new();
    Reflect::set(&result, &"privateKey".into(), &js_sys::Uint8Array::from(private_key.as_slice()))?;
    Reflect::set(&result, &"publicKey".into(), &js_sys::Uint8Array::from(public_key.as_slice()))?;
    Ok(result.into())
}

/// Seal `plaintext` to a recipient's raw 65-byte P-256 public key, bound to `context` (mandatory, at most 1 KiB).
/// Anyone with the public key can seal; the sender is not authenticated. Throws `BAD_PUBLIC_KEY`, `EMPTY_CONTEXT`,
/// `TOO_LARGE` (plaintext over 8 MiB or context over 1 KiB) or `RNG_FAILED`.
#[wasm_bindgen]
pub fn seal_to_key(recipient_public: &[u8], plaintext: &[u8], context: &[u8]) -> Result<Vec<u8>, JsValue> {
    hmmly_keys_core::seal::seal(recipient_public, plaintext, context).map_err(thrown_seal)
}

/// Open sealed data with the recipient's PKCS#8 private key and the same `context`. Throws `BAD_PRIVATE_KEY`,
/// `BAD_SEALED`, `EMPTY_CONTEXT`, `TOO_LARGE`, or `DECRYPT_FAILED` (wrong key, wrong context or altered data).
#[wasm_bindgen]
pub fn open_sealed(recipient_private: &[u8], sealed: &[u8], context: &[u8]) -> Result<Vec<u8>, JsValue> {
    hmmly_keys_core::seal::open(recipient_private, sealed, context).map(|plain| plain.to_vec()).map_err(thrown_seal)
}

/// Derive a sealing keypair from the account's P-256 private key (PKCS#8) and a non-empty `label` (at most 1 KiB),
/// deterministically: `{ privateKey: Uint8Array (PKCS#8), publicKey: Uint8Array (raw, 65 bytes) }`. Seal to the derived
/// key, never to the account key itself. Throws `EMPTY_LABEL`, `TOO_LARGE` or `BAD_PRIVATE_KEY`.
#[wasm_bindgen]
pub fn derive_sealing_keypair(account_private: &[u8], label: &[u8]) -> Result<JsValue, JsValue> {
    let (private_key, public_key) =
        hmmly_keys_core::seal::derive_sealing_keypair(account_private, label).map_err(thrown_seal)?;
    let result = Object::new();
    Reflect::set(&result, &"privateKey".into(), &js_sys::Uint8Array::from(private_key.as_slice()))?;
    Reflect::set(&result, &"publicKey".into(), &js_sys::Uint8Array::from(public_key.as_slice()))?;
    Ok(result.into())
}
