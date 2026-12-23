//! Header helpers.

/// Strip an optional case-insensitive `Bearer ` prefix and surrounding whitespace from a header value.
#[must_use]
pub fn bearer(header_value: &str) -> &str {
    let value = header_value.trim();
    match value.split_once(' ') {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => rest.trim(),
        _ => value,
    }
}
