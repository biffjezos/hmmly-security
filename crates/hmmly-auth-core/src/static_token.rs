use subtle::ConstantTimeEq;

use crate::Error;

/// The fewest characters a [`StaticToken`] may have (`openssl rand -hex 32` makes 64).
pub const MIN_STATIC_TOKEN_CHARS: usize = 32;

/// The most bytes a [`StaticToken`] may have: a request header cannot sensibly carry more.
pub const MAX_STATIC_TOKEN_BYTES: usize = 4096;

/// The one token of a server with no accounts: a request is let in when it presents exactly this secret. It never has a
/// weak or empty value, so a server that holds one cannot run without authentication. It does not implement `Debug`.
pub struct StaticToken(String);

impl StaticToken {
    /// The server's token, as configured. `published` lists values that appear in the application's repository or its
    /// history (placeholders, examples): they are long enough to pass the length check, so anyone could use them.
    ///
    /// # Errors
    /// The value is missing, shorter than [`MIN_STATIC_TOKEN_CHARS`], longer than [`MAX_STATIC_TOKEN_BYTES`], in
    /// `published`, or has a character that is not printable ASCII (a space included). The value is not in the error.
    pub fn new(value: Option<String>, published: &[&str]) -> Result<Self, Error> {
        value
            .filter(|token| (MIN_STATIC_TOKEN_CHARS..=MAX_STATIC_TOKEN_BYTES).contains(&token.len()))
            .filter(|token| token.bytes().all(|b| b.is_ascii_graphic()))
            .filter(|token| !published.contains(&token.as_str()))
            .map(Self)
            .ok_or_else(|| {
                Error::internal("the server token is missing, too short or long, published or not printable")
            })
    }

    /// Whether `presented` is the token. The time does not tell how much of a guess was right.
    #[must_use]
    pub fn matches(&self, presented: &str) -> bool {
        presented.as_bytes().ct_eq(self.0.as_bytes()).into()
    }

    /// Whether the value of an `Authorization` header is `Bearer ` and the token: exactly that scheme and one space.
    #[must_use]
    pub fn matches_header(&self, authorization: &str) -> bool {
        authorization.strip_prefix("Bearer ").is_some_and(|presented| self.matches(presented))
    }
}
