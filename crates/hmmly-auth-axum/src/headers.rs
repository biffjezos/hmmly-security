//! Security response headers, the Content-Security-Policy and the reports browsers send about it.
//!
//! The policy allows the application's own origin, the WebSocket of the same host and the sources the application
//! names; no inline script or style, no eval (only WebAssembly compilation, which the browser OPAQUE client needs), no
//! framing, no `<object>`, no foreign form targets. Nothing is logged here: a violation is handed to the application.

use axum::{
    body::Bytes,
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
};
use hmmly_auth_core::{Error, StaticToken, new_jti};

/// The largest report that is read; a longer one is accepted and ignored.
const MAX_REPORT_BYTES: usize = 8 * 1024;

const FIXED: [(&str, &str); 5] = [
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "strict-origin-when-cross-origin"),
    ("strict-transport-security", "max-age=31536000; includeSubDomains"),
    ("cross-origin-opener-policy", "same-origin"),
];

/// Every browser capability off; see [`SecurityHeaders::permissions_policy`].
const NO_PERMISSIONS: &str = "geolocation=(), camera=(), microphone=(), payment=(), usb=(), interest-cohort=()";

/// Whether the browser is told the policy, and whether it enforces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CspMode {
    /// No policy header.
    Off,
    /// Nothing is blocked; violations are reported.
    Report,
    /// Violations are blocked and reported.
    Enforce,
}

impl CspMode {
    /// `off`, `report` or `enforce`, in any case; unset or empty is `report`.
    ///
    /// # Errors
    /// Anything else: a typo must not silently turn the policy off.
    pub fn parse(value: Option<&str>) -> Result<Self, Error> {
        match value.unwrap_or_default().trim().to_ascii_lowercase().as_str() {
            "" | "report" => Ok(Self::Report),
            "enforce" => Ok(Self::Enforce),
            "off" => Ok(Self::Off),
            _ => Err(Error::Malformed("CSP_MODE")),
        }
    }
}

/// A violation a browser reported, cut down to what identifies no person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CspViolation {
    /// The violated directive.
    pub directive: String,
    /// Scheme and host of what was blocked, or the browser's keyword; no path, no query string.
    pub blocked: String,
}

/// The headers of one application. Put it in an `Arc`, call [`apply`](Self::apply) on every response and
/// [`report`](Self::report) on the route named as `report_path`.
pub struct SecurityHeaders {
    mode: CspMode,
    report_path: &'static str,
    report_key: String,
    accepts: StaticToken,
    images: Vec<String>,
    connect: Vec<String>,
    permissions: &'static str,
}

/// One source expression; anything that could end it or the directive is refused.
fn source(value: &str) -> Result<String, Error> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '*' | '/');
    if value.is_empty() || !value.chars().all(allowed) {
        return Err(Error::Malformed("CSP_SOURCE"));
    }
    Ok(value.to_owned())
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
}

impl SecurityHeaders {
    /// Headers with a new secret report key: only a browser that was served this policy can file a report.
    ///
    /// # Errors
    /// No randomness.
    pub fn new(mode: CspMode, report_path: &'static str) -> Result<Self, Error> {
        let report_key = new_jti()?;
        let accepts = StaticToken::new(Some(report_key.clone()), &[])?;
        Ok(Self {
            mode,
            report_path,
            report_key,
            accepts,
            images: Vec::new(),
            connect: Vec::new(),
            permissions: NO_PERMISSIONS,
        })
    }

    /// Also load images from `origin`.
    ///
    /// # Errors
    /// `origin` has a character a source expression cannot have.
    pub fn image_source(mut self, origin: &str) -> Result<Self, Error> {
        self.images.push(source(origin)?);
        Ok(self)
    }

    /// Also let scripts connect to `origin`.
    ///
    /// # Errors
    /// As [`image_source`](Self::image_source).
    pub fn connect_source(mut self, origin: &str) -> Result<Self, Error> {
        self.connect.push(source(origin)?);
        Ok(self)
    }

    /// The `Permissions-Policy` to send instead of one that turns everything off.
    #[must_use]
    pub fn permissions_policy(mut self, policy: &'static str) -> Self {
        self.permissions = policy;
        self
    }

    /// The policy for a request to `host`, which names the WebSocket origin. A `Host` that is not a plain host name
    /// is left out.
    #[must_use]
    pub fn policy(&self, host: &str) -> String {
        let mut connect = vec!["'self'".to_owned()];
        if valid_host(host) {
            connect.push(format!("wss://{host}"));
            if host.starts_with("localhost") || host.starts_with("127.0.0.1") {
                connect.push(format!("ws://{host}"));
            }
        }
        connect.extend_from_slice(&self.connect);
        let mut images = vec!["'self'".to_owned(), "data:".to_owned(), "blob:".to_owned()];
        images.extend_from_slice(&self.images);
        [
            "default-src 'self'",
            "script-src 'self' 'wasm-unsafe-eval'",
            "style-src 'self'",
            &format!("img-src {}", images.join(" ")),
            "font-src 'self'",
            &format!("connect-src {}", connect.join(" ")),
            "worker-src 'self' blob:",
            "manifest-src 'self'",
            "frame-src 'none'",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
            &format!("report-uri {}?k={}", self.report_path, self.report_key),
        ]
        .join("; ")
    }

    /// Set the security headers on a response to a request whose `Host` header was `host`.
    pub fn apply(&self, host: &str, headers: &mut HeaderMap) {
        for (name, value) in FIXED {
            headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
        }
        headers.insert(HeaderName::from_static("permissions-policy"), HeaderValue::from_static(self.permissions));
        let name = match self.mode {
            CspMode::Off => return,
            CspMode::Report => header::CONTENT_SECURITY_POLICY_REPORT_ONLY,
            CspMode::Enforce => header::CONTENT_SECURITY_POLICY,
        };
        if let Ok(value) = HeaderValue::from_str(&self.policy(host)) {
            headers.insert(name, value);
        }
    }

    /// Read a report sent to `report_path`. `key` is its `k` query parameter. Answer the returned status, or
    /// `204` with `Ok`; `Ok(None)` is a report that says nothing usable or is too long. The key is readable by every
    /// visitor, so it keeps out blind posts only: limit how often you log a violation.
    ///
    /// # Errors
    /// `404` without the current key, as if the address did not exist; `415` for another content type.
    pub fn report(
        &self,
        key: Option<&str>,
        headers: &HeaderMap,
        body: &Bytes,
    ) -> Result<Option<CspViolation>, StatusCode> {
        if !key.is_some_and(|key| self.accepts.matches(key)) {
            return Err(StatusCode::NOT_FOUND);
        }
        let kind = headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok()).unwrap_or_default();
        let kinds = ["application/csp-report", "application/reports+json", "application/json"];
        if !kinds.iter().any(|allowed| kind.starts_with(allowed)) {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        Ok((body.len() <= MAX_REPORT_BYTES).then(|| violation(body)).flatten())
    }
}

/// Scheme and host only (or the keyword).
fn origin_only(uri: &str) -> String {
    let host_of = |rest: &str| rest.split(['/', '?', '#']).next().unwrap_or_default().to_owned();
    let origin = match uri.split_once("://") {
        Some((scheme, rest)) => format!("{scheme}://{}", host_of(rest)),
        None => host_of(uri),
    };
    origin.chars().filter(char::is_ascii_graphic).take(100).collect()
}

/// A legacy `csp-report` body or a Reporting API one.
fn violation(body: &[u8]) -> Option<CspViolation> {
    let report: serde_json::Value = serde_json::from_slice(body).ok()?;
    let entry = match report.as_array() {
        Some(reports) => reports.first()?.get("body")?,
        None => report.get("csp-report")?,
    };
    let text = |names: &[&str]| names.iter().find_map(|name| entry.get(name)).and_then(serde_json::Value::as_str);
    let directive = text(&["effectiveDirective", "effective-directive", "violated-directive"])?;
    Some(CspViolation {
        directive: directive.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')).take(40).collect(),
        blocked: origin_only(text(&["blockedURL", "blocked-uri"]).unwrap_or_default()),
    })
}
