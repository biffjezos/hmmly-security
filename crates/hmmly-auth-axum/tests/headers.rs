//! Security headers, the Content-Security-Policy and its reports.

use axum::{
    body::Bytes,
    http::{HeaderMap, HeaderValue, StatusCode, header},
};
use hmmly_auth_axum::{CspMode, CspViolation, SecurityHeaders};

fn site(mode: CspMode) -> SecurityHeaders {
    SecurityHeaders::new(mode, "/csp-report").unwrap().image_source("https://tiles.example").unwrap()
}

fn key(site: &SecurityHeaders) -> String {
    let policy = site.policy("a.example");
    policy.split("/csp-report?k=").nth(1).unwrap().to_owned()
}

#[test]
fn a_typo_in_the_mode_does_not_turn_the_policy_off() {
    assert_eq!(CspMode::parse(None), Ok(CspMode::Report));
    assert_eq!(CspMode::parse(Some(" Enforce ")), Ok(CspMode::Enforce));
    assert_eq!(CspMode::parse(Some("off")), Ok(CspMode::Off));
    assert!(CspMode::parse(Some("enfroce")).is_err());
}

#[test]
fn the_policy_is_strict_and_names_only_what_was_added() {
    let policy = site(CspMode::Enforce).connect_source("https://geo.example").unwrap().policy("a.example");
    let directive = |name: &str| policy.split("; ").find(|d| d.starts_with(name)).unwrap().to_owned();
    assert_eq!(directive("script-src"), "script-src 'self' 'wasm-unsafe-eval'");
    assert_eq!(directive("img-src"), "img-src 'self' data: blob: https://tiles.example");
    assert_eq!(directive("connect-src"), "connect-src 'self' wss://a.example https://geo.example");
    assert!(directive("frame-ancestors").ends_with("'none'"));
    assert!(directive("object-src").ends_with("'none'"));
    assert!(!directive("default-src").contains('*'));
}

#[test]
fn neither_a_host_header_nor_a_source_can_inject_policy_text() {
    let site = site(CspMode::Report);
    assert!(site.policy("127.0.0.1:8099").contains("ws://127.0.0.1:8099"));
    assert!(!site.policy("x.example; script-src *").contains("x.example"));
    for bad in ["", "https://a.example; script-src *", "https://a.example b", "'unsafe-inline'"] {
        assert!(SecurityHeaders::new(CspMode::Report, "/r").unwrap().image_source(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_headers_follow_the_mode_and_capabilities_are_off_unless_asked_for() {
    let apply = |site: SecurityHeaders| {
        let mut headers = HeaderMap::new();
        site.apply("a.example", &mut headers);
        headers
    };
    let off = apply(site(CspMode::Off));
    assert_eq!(off["x-content-type-options"], "nosniff");
    assert_eq!(off["x-frame-options"], "DENY");
    assert!(off["permissions-policy"].to_str().unwrap().contains("camera=()"));
    assert!(!off.contains_key(header::CONTENT_SECURITY_POLICY));
    assert!(!off.contains_key(header::CONTENT_SECURITY_POLICY_REPORT_ONLY));
    assert!(apply(site(CspMode::Report)).contains_key(header::CONTENT_SECURITY_POLICY_REPORT_ONLY));
    let enforced = apply(site(CspMode::Enforce).permissions_policy("camera=(self)"));
    assert!(enforced.contains_key(header::CONTENT_SECURITY_POLICY));
    assert_eq!(enforced["permissions-policy"], "camera=(self)");
}

#[test]
fn a_report_needs_the_current_key_and_a_report_content_type() {
    let site = site(CspMode::Report);
    let key = key(&site);
    assert_eq!(key.len(), 32);
    assert_ne!(key, self::key(&self::site(CspMode::Report)), "a new key for every start");
    let send = |key: Option<&str>, kind: &'static str, body: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        site.report(key, &headers, &Bytes::from(body.to_owned()))
    };
    let report = "application/csp-report";
    for wrong in [None, Some("wrong"), Some(&key[1..])] {
        assert_eq!(send(wrong, report, "{}"), Err(StatusCode::NOT_FOUND));
    }
    assert_eq!(send(Some(&key), "text/plain", "{}"), Err(StatusCode::UNSUPPORTED_MEDIA_TYPE));
    assert_eq!(send(Some(&key), report, "not json"), Ok(None));

    let found = |directive: &str, blocked: &str| {
        Ok(Some(CspViolation { directive: directive.into(), blocked: blocked.into() }))
    };
    let legacy = r#"{"csp-report":{"violated-directive":"script-src-elem","blocked-uri":"https://evil.example/a.js?token=SECRET"}}"#;
    assert_eq!(send(Some(&key), report, legacy), found("script-src-elem", "https://evil.example"));
    let modern = r#"[{"body":{"effectiveDirective":"img-src","blockedURL":"inline"}}]"#;
    assert_eq!(send(Some(&key), "application/reports+json", modern), found("img-src", "inline"));
    let long = format!("{legacy}{}", " ".repeat(8 * 1024));
    assert_eq!(send(Some(&key), report, &long), Ok(None));
}
