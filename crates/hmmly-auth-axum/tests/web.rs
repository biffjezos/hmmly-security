//! Cross-site request refusal and the session cookie.

use axum::http::{HeaderMap, HeaderName, HeaderValue, Method};
use hmmly_auth_axum::{SessionCookie, csrf_ok, from_website, origin_matches_host, websocket_from_website};

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    pairs.iter().map(|(k, v)| (k.parse::<HeaderName>().unwrap(), HeaderValue::from_str(v).unwrap())).collect()
}

const HOST: (&str, &str) = ("host", "a.example");
const OWN: (&str, &str) = ("x-requested-with", "app");

#[test]
fn a_change_needs_the_custom_header_and_reading_needs_nothing() {
    assert!(csrf_ok(&Method::GET, &headers(&[]), "app"));
    assert!(csrf_ok(&Method::HEAD, &headers(&[]), "app"));
    assert!(!csrf_ok(&Method::POST, &headers(&[HOST]), "app"));
    assert!(!csrf_ok(&Method::POST, &headers(&[("x-requested-with", "XMLHttpRequest")]), "app"));
    assert!(csrf_ok(&Method::DELETE, &headers(&[OWN]), "app"));
}

#[test]
fn a_foreign_origin_or_site_is_refused_even_with_the_header() {
    let with = |extra| csrf_ok(&Method::POST, &headers(&[OWN, HOST, extra]), "app");
    assert!(with(("origin", "https://a.example")));
    for origin in ["https://evil.example", "null", "https://a.example.evil.example"] {
        assert!(!with(("origin", origin)), "{origin}");
    }
    assert!(with(("sec-fetch-site", "same-origin")));
    assert!(!with(("sec-fetch-site", "cross-site")));
    assert!(!with(("sec-fetch-site", "same-site")));
    assert!(origin_matches_host(&headers(&[("x-forwarded-host", "a.example"), ("origin", "https://a.example")])));
}

#[test]
fn only_the_websites_own_pages_count_as_the_website() {
    let from = |extra: &[(&str, &str)]| from_website(&headers(&[&[HOST][..], extra].concat()));
    assert!(from(&[("sec-fetch-site", "same-origin")]));
    for site in ["cross-site", "same-site", "none"] {
        assert!(!from(&[("sec-fetch-site", site)]), "{site}");
    }
    assert!(!from(&[("sec-fetch-site", "cross-site"), ("origin", "https://a.example")]));
    assert!(from(&[("origin", "https://a.example")]));
    assert!(!from(&[("origin", "https://evil.example")]));
    assert!(!from(&[("origin", "null")]));
    assert!(from(&[("referer", "https://a.example/page/")]));
    assert!(!from(&[("referer", "https://evil.example/a.example")]));
    assert!(!from(&[]));
}

#[test]
fn websocket_handshakes_need_an_origin_that_is_this_site() {
    assert!(websocket_from_website(&headers(&[HOST, ("origin", "https://a.example")])));
    assert!(!websocket_from_website(&headers(&[HOST])));
    assert!(!websocket_from_website(&headers(&[HOST, ("origin", "https://evil.example")])));
    let mut not_text = headers(&[HOST]);
    not_text.insert("origin", HeaderValue::from_bytes(b"https://\xffa.example").unwrap());
    assert!(!websocket_from_website(&not_text));
}

#[test]
fn the_cookie_is_strict_and_read_by_its_exact_name() {
    let cookie = SessionCookie("sid");
    for needle in ["sid=abc", "HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
        assert!(cookie.set("abc").contains(needle), "{needle}");
    }
    assert!(cookie.clear().contains("Max-Age=0") && cookie.clear().contains("HttpOnly"));
    assert_eq!(cookie.read(&headers(&[("cookie", "xsid=1; sid=2")])), Some("2"));
    assert_eq!(cookie.read(&headers(&[("cookie", "xsid=1")])), None);
    assert_eq!(cookie.read(&headers(&[])), None);
}
