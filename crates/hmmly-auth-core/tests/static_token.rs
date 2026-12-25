//! The static server token. Every accepted value is generated per run, so none is written in the repository.

use hmmly_auth_core::{MAX_STATIC_TOKEN_BYTES, MIN_STATIC_TOKEN_CHARS, StaticToken, new_jti};

fn value() -> String {
    new_jti().unwrap()
}

#[test]
fn refuses_missing_weak_and_unsendable_values() {
    let good = value();
    assert_eq!(good.len(), MIN_STATIC_TOKEN_CHARS);
    for refused in [
        None,
        Some(String::new()),
        Some(good[1..].to_owned()),
        Some(format!("{good} x")),
        Some(format!("{good}\u{e9}")),
        Some("a".repeat(MAX_STATIC_TOKEN_BYTES + 1)),
    ] {
        assert!(StaticToken::new(refused, &[]).is_err());
    }
    assert!(StaticToken::new(Some(good), &[]).is_ok());
}

#[test]
fn refuses_published_values() {
    let published = value();
    assert!(StaticToken::new(Some(published.clone()), &[&published]).is_err());
}

#[test]
fn only_the_exact_token_matches() {
    let secret = value();
    let token = StaticToken::new(Some(secret.clone()), &[]).unwrap();
    assert!(token.matches(&secret));
    assert!(token.matches_header(&format!("Bearer {secret}")));
    for refused in [String::new(), secret[1..].to_owned(), format!("{secret}x")] {
        assert!(!token.matches(&refused));
        assert!(!token.matches_header(&format!("Bearer {refused}")));
    }
    for header in [secret.clone(), format!("bearer {secret}"), format!("Bearer  {secret}"), format!("Basic {secret}")] {
        assert!(!token.matches_header(&header));
    }
}
