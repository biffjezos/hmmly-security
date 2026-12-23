//! Signing keys. Only a [`Signer`] can issue tokens; a [`Verifier`](crate::Verifier) cannot.

use std::marker::PhantomData;

use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde::Serialize;

use crate::{
    Assertion, Attestation, Attested, Claims, Error, Forwarded, Kind, SERVICE_ROLE, Service, ServiceClaims, User,
    Verifier,
};

/// Generate an Ed25519 key pair: `(pkcs8 private key, 32-byte public key)`.
/// Give the private key to [`Signer::ed25519`] and the public key to [`Verifier::with_ed25519`].
pub fn generate_ed25519() -> Result<(Vec<u8>, Vec<u8>), Error> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(Error::internal)?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(Error::internal)?;
    Ok((pkcs8.as_ref().to_vec(), pair.public_key().as_ref().to_vec()))
}

/// Signs tokens of kind `K` with one Ed25519 key. The key id is written into every token.
pub struct Signer<K> {
    enc: EncodingKey,
    kid: String,
    issuer: Option<String>,
    audience: Option<String>,
    public: Vec<u8>,
    kind: PhantomData<fn() -> K>,
}

impl<K> std::fmt::Debug for Signer<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Signer(..)")
    }
}

impl<K: Kind> Signer<K> {
    /// Ed25519 with a PKCS#8 private key (see [`generate_ed25519`]) and the key id written into every token.
    /// For service tokens the key id is the service name.
    pub fn ed25519(pkcs8: &[u8], kid: &str) -> Result<Self, Error> {
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(Error::internal)?;
        Ok(Self {
            enc: EncodingKey::from_ed_der(pkcs8),
            kid: kid.to_owned(),
            issuer: None,
            audience: None,
            public: pair.public_key().as_ref().to_vec(),
            kind: PhantomData,
        })
    }

    /// Write `iss` into every token this signer issues.
    #[must_use]
    pub fn issuer(mut self, issuer: &str) -> Self {
        self.issuer = Some(issuer.to_owned());
        self
    }

    /// Write `aud` into every token this signer issues. Ignored for assertions, which carry
    /// their own audience per token.
    #[must_use]
    pub fn audience(mut self, audience: &str) -> Self {
        self.audience = Some(audience.to_owned());
        self
    }

    /// The verify-only counterpart of this signer: the public half of the same key, expecting
    /// this signer's issuer and audience.
    pub fn verifier(&self) -> Result<Verifier<K>, Error> {
        let mut verifier = Verifier::new().with_ed25519(&self.kid, &self.public)?;
        if let Some(issuer) = &self.issuer {
            verifier = verifier.expect_issuer(issuer);
        }
        if let (Some(audience), false) = (&self.audience, K::NEEDS_AUDIENCE) {
            verifier = verifier.expect_audience(audience);
        }
        Ok(verifier)
    }

    /// Serialize `claims`, stamp `iss`/`aud`, and sign with the key id and token type.
    fn sign(&self, claims: &impl Serialize) -> Result<String, Error> {
        let mut payload = serde_json::to_value(claims).map_err(Error::internal)?;
        let object = payload.as_object_mut().ok_or_else(|| Error::internal("claims must be a JSON object"))?;
        if let Some(issuer) = &self.issuer {
            object.insert("iss".into(), issuer.as_str().into());
        }
        if let (Some(audience), false) = (&self.audience, K::NEEDS_AUDIENCE) {
            object.insert("aud".into(), audience.as_str().into());
        }
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(self.kid.clone());
        header.typ = Some(K::TYP.to_owned());
        encode(&header, &payload, &self.enc).map_err(Error::internal)
    }
}

impl Signer<User> {
    /// Sign user claims. Fails if the extension reuses a registered claim name or the role is `service`
    /// (reserved for service tokens).
    pub fn issue<E: Serialize>(&self, claims: &Claims<E>) -> Result<String, Error> {
        if claims.role == SERVICE_ROLE {
            return Err(Error::internal("the role service is reserved for service tokens"));
        }
        claims.check_extension()?;
        self.sign(claims)
    }
}

impl Signer<Service> {
    /// Sign service claims. `sub` must be the key id, which is the service's name.
    pub fn issue(&self, claims: &ServiceClaims) -> Result<String, Error> {
        if self.kid == claims.sub {
            self.sign(claims)
        } else {
            Err(Error::internal("a service signer may only name itself as sub"))
        }
    }
}

impl Signer<Forwarded> {
    /// Sign an assertion. Fails if the extension reuses a registered claim name.
    pub fn issue<E: Serialize>(&self, assertion: &Assertion<E>) -> Result<String, Error> {
        assertion.check_extension()?;
        self.sign(assertion)
    }
}

impl Signer<Attested> {
    /// Sign an attestation. `iss` must be this signer's key id, so one issuer cannot mint for another.
    /// Fails if the extension reuses a registered claim name.
    pub fn issue<E: Serialize>(&self, attestation: &Attestation<E>) -> Result<String, Error> {
        if self.kid != attestation.iss || self.issuer.as_ref().is_some_and(|i| *i != attestation.iss) {
            return Err(Error::internal("an attestation signer may only name itself as iss"));
        }
        attestation.check_extension()?;
        self.sign(attestation)
    }
}
