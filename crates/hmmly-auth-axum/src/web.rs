//! Protection for an application whose own web pages hold the session in a cookie: cross-site request refusal and the
//! cookie itself. No response bodies: the application answers a refusal in its own words.
//!
//! The host is compared with `Host` and, behind a proxy, `X-Forwarded-Host`. A browser cannot be made to send either
//! by another site; a script can send anything, so [`from_website`] keeps out casual use, not a determined imitator.

use axum::http::{HeaderMap, Method, header};

fn text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// Host part of an `Origin` or `Referer` value; `None` for `null` and anything that is not `http(s)://host...`.
fn authority(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    rest.split('/').next().filter(|host| !host.is_empty())
}

fn is_this_host(headers: &HeaderMap, authority: &str) -> bool {
    ["host", "x-forwarded-host"]
        .iter()
        .any(|name| text(headers, name).is_some_and(|host| authority.eq_ignore_ascii_case(host)))
}

/// `Origin`, when present, names this server's own host. No `Origin` header (some same-origin requests) passes.
#[must_use]
pub fn origin_matches_host(headers: &HeaderMap) -> bool {
    text(headers, "origin")
        .is_none_or(|origin| authority(origin).is_some_and(|authority| is_this_host(headers, authority)))
}

/// Whether a request may go on as far as cross-site request forgery is concerned. `GET`, `HEAD` and `OPTIONS` pass
/// (they must change nothing). Anything else needs `X-Requested-With: <requested_with>` (another site cannot add it
/// without a CORS preflight, which the application must not allow), and `Sec-Fetch-Site` and `Origin`, when sent, must
/// say same-origin.
#[must_use]
pub fn csrf_ok(method: &Method, headers: &HeaderMap, requested_with: &str) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return true;
    }
    text(headers, "x-requested-with") == Some(requested_with)
        && text(headers, "sec-fetch-site").is_none_or(|site| matches!(site, "same-origin" | "none"))
        && origin_matches_host(headers)
}

/// Whether the request looks like it comes from this website's own pages. `Sec-Fetch-Site` decides when sent (only
/// `same-origin` counts), else `Origin`, else `Referer`; a request with none of them does not.
#[must_use]
pub fn from_website(headers: &HeaderMap) -> bool {
    if let Some(site) = text(headers, "sec-fetch-site") {
        return site == "same-origin";
    }
    text(headers, "origin")
        .or_else(|| text(headers, "referer"))
        .and_then(authority)
        .is_some_and(|authority| is_this_host(headers, authority))
}

/// WebSocket handshakes: browsers always send `Origin`, and it must be this site.
#[must_use]
pub fn websocket_from_website(headers: &HeaderMap) -> bool {
    headers.contains_key(header::ORIGIN) && origin_matches_host(headers)
}

/// The session cookie: `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`. The name is the application's.
#[derive(Debug, Clone, Copy)]
pub struct SessionCookie(pub &'static str);

impl SessionCookie {
    /// The `Set-Cookie` value that stores `token`.
    #[must_use]
    pub fn set(self, token: &str) -> String {
        format!("{}={token}; HttpOnly; Secure; SameSite=Strict; Path=/", self.0)
    }

    /// The `Set-Cookie` value that removes the cookie.
    #[must_use]
    pub fn clear(self) -> String {
        format!("{}=; Max-Age=0; HttpOnly; Secure; SameSite=Strict; Path=/", self.0)
    }

    /// The cookie's value in the request's `Cookie` header, if it has one.
    #[must_use]
    pub fn read(self, headers: &HeaderMap) -> Option<&str> {
        text(headers, "cookie")?.split(';').find_map(|part| {
            let (name, value) = part.trim().split_once('=')?;
            (name.trim() == self.0).then(|| value.trim())
        })
    }
}
