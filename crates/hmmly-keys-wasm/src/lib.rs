//! Browser client for hmmly-keys part B2. Storage stays in JavaScript; every export is a pure function.
//! Errors are thrown as the exact strings `EMPTY_ACCOUNT`, `EMPTY_KEY`, `BAD_PIN` and `KEY_MISMATCH`.
#![forbid(unsafe_code)]

use hmmly_keys_core::{Error, KeyRef, Observation};
use js_sys::{Object, Reflect};
use wasm_bindgen::prelude::*;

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
// wasm-bindgen cannot take `Option<&str>`, so the stored pin arrives owned.
#[allow(clippy::needless_pass_by_value)]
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
