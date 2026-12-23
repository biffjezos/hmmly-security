//! Behaviour of claims, keys, policies and revocation.

use std::{collections::HashMap, sync::LazyLock, time::Duration};

use hmmly_auth_core::{
    Any, App, Claims, Denied, Error, Policy, Service, ServiceClaims, Signer, TokenVersionStore, User, Verifier,
    authenticate, bearer, generate_ed25519,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};

/// One throwaway key pair for the whole file (private PKCS#8, public).
static PAIR: LazyLock<(Vec<u8>, Vec<u8>)> = LazyLock::new(|| generate_ed25519().unwrap());

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Ext {
    tier: String,
    account_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nickname: Option<String>,
}

#[derive(Default)]
struct Versions(HashMap<String, u32>);

impl TokenVersionStore for Versions {
    async fn token_version(&self, account: &str) -> Result<Option<u32>, Error> {
        Ok(self.0.get(account).copied())
    }
}

struct Test;
impl App for Test {
    type Ext = Ext;
    type Versions = Versions;
}

struct Admin;
impl Policy<Test> for Admin {
    fn check(c: &Claims<Ext>) -> Result<(), Denied> {
        if c.role == "admin" { Ok(()) } else { Err(Denied("ADMIN_REQUIRED")) }
    }
}

/// Allows everyone but keeps the default `revocable` (always true).
struct Strict;
impl Policy<Test> for Strict {
    fn check(_: &Claims<Ext>) -> Result<(), Denied> {
        Ok(())
    }
}

fn ext() -> Ext {
    Ext { tier: "regular".into(), account_type: "user".into(), nickname: None }
}

fn signer() -> Signer<User> {
    Signer::ed25519(&PAIR.0, "k1").unwrap()
}

fn verifier() -> Verifier<User> {
    Verifier::new().with_ed25519("k1", &PAIR.1).unwrap()
}

fn versions(account: &str, tv: u32) -> Versions {
    Versions(HashMap::from([(account.to_string(), tv)]))
}

#[test]
fn claims_round_trip_with_flattened_extension() {
    let claims = Claims::new("u1", "user", Some(3), Duration::from_mins(1), ext());
    let token = signer().issue(&claims).unwrap();
    let back: Claims<Ext> = verifier().verify_user(&token).unwrap();
    assert_eq!(back, claims);
}

#[test]
fn extension_fields_share_the_json_object_with_registered_claims() {
    let claims = Claims::new("u1", "user", Some(3), Duration::from_mins(1), ext());
    let json = serde_json::to_value(&claims).unwrap();
    for name in ["sub", "role", "tv", "iat", "exp", "tier", "account_type"] {
        assert!(json.get(name).is_some(), "missing {name}");
    }
}

#[test]
fn extension_reusing_a_registered_name_is_refused() {
    #[derive(Serialize)]
    struct Bad {
        role: String,
    }
    let claims = Claims::new("u1", "user", None, Duration::from_mins(1), Bad { role: "admin".into() });
    assert!(matches!(signer().issue(&claims), Err(Error::Internal(_))));
}

#[test]
fn unit_extension_works() {
    let claims = Claims::new("u1", "user", None, Duration::from_mins(1), ());
    let token = signer().issue(&claims).unwrap();
    assert_eq!(verifier().verify_user::<()>(&token).unwrap().sub, "u1");
}

#[test]
fn wrong_key_expired_and_other_algorithms_are_rejected() {
    let claims = Claims::new("u1", "user", Some(0), Duration::from_mins(1), ext());
    let token = signer().issue(&claims).unwrap();
    let (_, other_public) = generate_ed25519().unwrap();
    let other = Verifier::<User>::new().with_ed25519("k1", &other_public).unwrap();
    assert_eq!(other.verify_user::<Ext>(&token), Err(Error::TokenInvalid));

    let mut expired = claims.clone();
    expired.iat -= 10_000;
    expired.exp -= 10_000;
    assert_eq!(verifier().verify_user::<Ext>(&signer().issue(&expired).unwrap()), Err(Error::TokenInvalid));

    // HMAC tokens are never accepted, with or without the key id, whatever bytes serve as the secret
    // (here the public key itself, the classic algorithm-confusion attack).
    for alg in [Algorithm::HS256, Algorithm::HS384, Algorithm::HS512] {
        for kid in [Some("k1".to_owned()), None] {
            let mut header = Header::new(alg);
            header.kid = kid;
            let hmac = encode(&header, &claims, &EncodingKey::from_secret(&PAIR.1)).unwrap();
            assert_eq!(verifier().verify_user::<Ext>(&hmac), Err(Error::TokenInvalid), "{alg:?}");
        }
    }

    // An unsigned token with `alg: none`.
    let none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1MSJ9.";
    assert_eq!(verifier().verify_user::<Ext>(none), Err(Error::TokenInvalid));
}

#[test]
fn user_and_service_tokens_are_not_interchangeable() {
    let (private, public) = generate_ed25519().unwrap();
    let signer_service = Signer::<Service>::ed25519(&private, "gateway").unwrap();
    let service = Verifier::<Service>::new().with_ed25519("gateway", &public).unwrap();
    let token = signer_service.issue(&ServiceClaims::new("gateway", Duration::from_mins(1))).unwrap();
    assert_eq!(service.verify_service(&token).unwrap().sub, "gateway");
    assert_eq!(verifier().verify_user::<Ext>(&token), Err(Error::TokenInvalid));

    let user = signer().issue(&Claims::new("u1", "user", None, Duration::from_mins(1), ext())).unwrap();
    assert_eq!(service.verify_service(&user), Err(Error::ServiceTokenInvalid));

    // Even with a matching key and key id, a token whose role is not `service` is refused.
    let named_like_the_user = Signer::<User>::ed25519(&private, "u1").unwrap();
    let user = named_like_the_user.issue(&Claims::new("u1", "user", None, Duration::from_mins(1), ext())).unwrap();
    let same = Verifier::<Service>::new().with_ed25519("u1", &public).unwrap();
    assert_eq!(same.verify_service(&user), Err(Error::NotServiceToken));
}

#[tokio::test]
async fn revocation_matches_token_version_and_fails_closed() {
    let token = signer().issue(&Claims::new("u1", "user", Some(2), Duration::from_mins(1), ext())).unwrap();
    let ok = authenticate::<Test, Any>(&verifier(), &versions("u1", 2), &token).await;
    assert_eq!(ok.unwrap().sub, "u1");
    let stale = authenticate::<Test, Any>(&verifier(), &versions("u1", 3), &token).await;
    assert_eq!(stale.unwrap_err(), Error::TokenRevoked);
    let gone = authenticate::<Test, Any>(&verifier(), &Versions::default(), &token).await;
    assert_eq!(gone.unwrap_err(), Error::TokenRevoked);
}

#[tokio::test]
async fn tokens_without_a_version_are_not_revocable_under_any_but_are_under_strict_policies() {
    let guest = signer().issue(&Claims::new("g1", "guest", None, Duration::from_mins(1), ext())).unwrap();
    assert!(authenticate::<Test, Any>(&verifier(), &Versions::default(), &guest).await.is_ok());

    let err = authenticate::<Test, Strict>(&verifier(), &Versions::default(), &guest).await;
    assert_eq!(err.unwrap_err(), Error::TokenRevoked);
}

#[tokio::test]
async fn policy_denial_carries_its_code_and_skips_the_store() {
    struct Exploding;
    impl TokenVersionStore for Exploding {
        async fn token_version(&self, _: &str) -> Result<Option<u32>, Error> {
            panic!("store must not be consulted when the policy refuses");
        }
    }
    struct Boom;
    impl App for Boom {
        type Ext = Ext;
        type Versions = Exploding;
    }
    impl Policy<Boom> for Admin {
        fn check(c: &Claims<Ext>) -> Result<(), Denied> {
            if c.role == "admin" { Ok(()) } else { Err(Denied("ADMIN_REQUIRED")) }
        }
    }
    let token = signer().issue(&Claims::new("u1", "user", Some(0), Duration::from_mins(1), ext())).unwrap();
    let err = authenticate::<Boom, Admin>(&verifier(), &Exploding, &token).await.unwrap_err();
    assert_eq!((err.code(), err.status()), ("ADMIN_REQUIRED", 403));
}

#[test]
fn bearer_prefix_handling() {
    assert_eq!(bearer("Bearer abc"), "abc");
    assert_eq!(bearer("bearer  abc "), "abc");
    assert_eq!(bearer("BEARER abc"), "abc");
    assert_eq!(bearer("abc"), "abc");
    assert_eq!(bearer(""), "");
}

#[test]
fn error_display_never_leaks_detail() {
    let e = Error::internal("mongodb://user:password@host");
    assert_eq!(e.to_string(), "INTERNAL");
    assert_eq!((e.code(), e.status()), ("INTERNAL", 500));
}
