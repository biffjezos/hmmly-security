//! Verification keys. A [`Verifier`] holds only public keys, so it can never sign.

use std::{marker::PhantomData, time::Duration};

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::{
    Assertion, Attestation, Attested, Claims, Error, Forwarded, Kind, SERVICE_ROLE, Service, ServiceClaims, User,
    claims::now,
};

/// Verifies a token of kind `K`.
pub trait Verify<K: Kind> {
    /// The claims of a valid token, or `None`. Callers map `None` to the error of their kind.
    fn verify<C: DeserializeOwned>(&self, token: &str) -> Option<C>;
}

#[derive(Clone)]
struct Entry {
    kid: String,
    key: DecodingKey,
}

/// A small set of verification keys for tokens of kind `K`.
///
/// A verifier cannot issue tokens; there is no such method:
///
/// ```compile_fail
/// use std::time::Duration;
/// use hmmly_auth_core::{Claims, User, Verifier};
/// let verifier = Verifier::<User>::new();
/// let _ = verifier.issue(&Claims::new("u1", "user", None, Duration::from_secs(60), ()));
/// ```
///
/// The key is picked by the token's key id. Every key is Ed25519 and the algorithm is never taken from the
/// token: a token whose header names another algorithm (HS256 included) is refused, and so is a token without a key id.
#[derive(Clone)]
pub struct Verifier<K> {
    entries: Vec<Entry>,
    issuer: Option<String>,
    audience: Option<String>,
    leeway: u64,
    max_ttl: Option<u64>,
    kind: PhantomData<fn() -> K>,
}

impl<K> std::fmt::Debug for Verifier<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Verifier(..)")
    }
}

impl<K: Kind> Default for Verifier<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Kind> Verifier<K> {
    /// An empty set: it refuses every token until keys are added.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            issuer: None,
            audience: None,
            leeway: K::LEEWAY_SECS,
            max_ttl: K::MAX_TTL_SECS,
            kind: PhantomData,
        }
    }

    /// Add an Ed25519 public key (32 bytes) under a key id.
    pub fn with_ed25519(mut self, kid: &str, public_key: &[u8]) -> Result<Self, Error> {
        if public_key.len() != 32 {
            return Err(Error::internal("an Ed25519 public key is 32 bytes"));
        }
        if self.entries.iter().any(|entry| entry.kid == kid) {
            return Err(Error::internal("duplicate key id"));
        }
        self.entries.push(Entry { kid: kid.to_owned(), key: DecodingKey::from_ed_der(public_key) });
        Ok(self)
    }

    /// Require this `iss`.
    #[must_use]
    pub fn expect_issuer(mut self, issuer: &str) -> Self {
        self.issuer = Some(issuer.to_owned());
        self
    }

    /// Require this `aud`. Mandatory for assertions: without it, every assertion is refused.
    #[must_use]
    pub fn expect_audience(mut self, audience: &str) -> Self {
        self.audience = Some(audience.to_owned());
        self
    }

    /// Clock leeway when checking expiry. Defaults: 60 s for user and service tokens, 5 s for assertions.
    #[must_use]
    pub fn leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway.as_secs();
        self
    }

    fn claims(&self, token: &str) -> Option<Map<String, Value>> {
        let header = decode_header(token).ok()?;
        if header.typ.as_deref().unwrap_or("JWT") != K::TYP {
            return None;
        }
        let kid = header.kid.as_deref()?;
        let entry = self.entries.iter().find(|entry| entry.kid == kid)?;
        if header.alg != Algorithm::EdDSA {
            return None;
        }
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.leeway = self.leeway;
        validation.validate_aud = false; // checked below
        let Value::Object(claims) = decode::<Value>(token, &entry.key, &validation).ok()?.claims else {
            return None;
        };
        (K::bound(&claims, kid) && self.scoped(&claims) && self.lifetime_ok(&claims)).then_some(claims)
    }

    /// Kinds with a lifetime limit also need `iat`: not issued in the future (beyond the leeway) and
    /// `0 < exp - iat <= limit`.
    fn lifetime_ok(&self, claims: &Map<String, Value>) -> bool {
        let Some(max) = self.max_ttl else { return true };
        let (Some(iat), Some(exp)) =
            (claims.get("iat").and_then(Value::as_u64), claims.get("exp").and_then(Value::as_u64))
        else {
            return false;
        };
        iat <= now().saturating_add(self.leeway) && exp > iat && exp - iat <= max
    }

    fn scoped(&self, claims: &Map<String, Value>) -> bool {
        if K::NEEDS_AUDIENCE && self.audience.is_none() {
            return false;
        }
        let matches = |expected: &Option<String>, name: &str| match (expected, claims.get(name)) {
            (None, _) => true,
            (Some(expected), Some(Value::String(found))) => expected == found,
            (Some(_), _) => false,
        };
        matches(&self.issuer, "iss") && matches(&self.audience, "aud")
    }
}

impl<K: Kind> Verify<K> for Verifier<K> {
    fn verify<C: DeserializeOwned>(&self, token: &str) -> Option<C> {
        serde_json::from_value(Value::Object(self.claims(token)?)).ok()
    }
}

impl Verifier<User> {
    /// Verify a user token.
    pub fn verify_user<E: DeserializeOwned>(&self, token: &str) -> Result<Claims<E>, Error> {
        self.verify(token).ok_or(Error::TokenInvalid)
    }
}

impl Verifier<Service> {
    /// Verify a service token: signature, expiry, key-bound `sub` and `role == "service"`.
    pub fn verify_service(&self, token: &str) -> Result<ServiceClaims, Error> {
        let claims: ServiceClaims = self.verify(token).ok_or(Error::ServiceTokenInvalid)?;
        if claims.role == SERVICE_ROLE { Ok(claims) } else { Err(Error::NotServiceToken) }
    }
}

impl Verifier<Forwarded> {
    /// Verify an assertion: type, signature, expiry and audience.
    pub fn verify_assertion<E: DeserializeOwned>(&self, token: &str) -> Result<Assertion<E>, Error> {
        self.verify(token).ok_or(Error::AssertionInvalid)
    }
}

impl Verifier<Attested> {
    /// Verify an attestation: type, signature, expiry, audience, `iss` equal to the key id, a well-formed `jti`
    /// and a lifetime within the limit. Use [`consume_attestation`](crate::consume_attestation) to also accept it once.
    pub fn verify_attestation<E: DeserializeOwned>(&self, token: &str) -> Result<Attestation<E>, Error> {
        self.verify(token).ok_or(Error::AttestationInvalid)
    }

    /// Accept attestations that live at most `ttl`. Can only lower the library ceiling
    /// ([`MAX_ATTESTATION_TTL`](crate::MAX_ATTESTATION_TTL)); a longer value is shortened to it.
    #[must_use]
    pub fn max_ttl(mut self, ttl: Duration) -> Self {
        self.max_ttl = Some(ttl.as_secs().min(Attested::MAX_TTL_SECS.unwrap_or(0)));
        self
    }
}
