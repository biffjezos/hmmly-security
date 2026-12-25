//! One-time tickets: a short-lived, single-use secret that stands for a session, for example to open a WebSocket
//! (sent as the first frame, never in a URL). Only its SHA-256 reaches the store, so reading the store yields no
//! usable ticket.

use std::{
    future::{Future, poll_fn},
    pin::pin,
    task::Poll,
    thread::sleep,
    time::Duration,
};

use ring::{
    digest::{SHA256, digest},
    rand::{SecureRandom, SystemRandom},
};

use crate::{Error, claims::hex};

/// Storage for tickets. Every implementation must pass [`ticket_conformance`].
pub trait TicketStore: Send + Sync {
    /// Keep `value` under `hash` for `ttl`, counted against `owner`.
    fn put(
        &self,
        hash: &str,
        owner: &str,
        value: Vec<u8>,
        ttl: Duration,
    ) -> impl Future<Output = Result<(), Error>> + Send;
    /// Remove and return the value in ONE atomic step; `None` if unknown, taken or expired (the expiry belongs in
    /// the same query, not in a later check).
    fn take(&self, hash: &str) -> impl Future<Output = Result<Option<Vec<u8>>, Error>> + Send;
    /// How many of `owner`'s tickets are neither taken nor expired.
    fn live(&self, owner: &str) -> impl Future<Output = Result<u64, Error>> + Send;
}

/// Whether `text` is shaped like a ticket: 64 lowercase hex characters.
#[must_use]
pub fn is_ticket(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hash(ticket: &str) -> String {
    hex(digest(&SHA256, ticket.as_bytes()).as_ref())
}

/// Issues and redeems tickets over a [`TicketStore`].
#[derive(Debug)]
pub struct Tickets<S> {
    store: S,
    ttl: Duration,
    max_live: u64,
}

impl<S: TicketStore> Tickets<S> {
    /// Tickets that live `ttl`, at most `max_live` unredeemed per owner. The cap is checked before the insert, not
    /// atomically with it, so parallel requests can pass it by a few for one `ttl`.
    pub fn new(store: S, ttl: Duration, max_live: u64) -> Self {
        Self { store, ttl, max_live }
    }

    /// A new ticket (32 random bytes, hex) that gives back `value` once. [`Error::RateLimited`] if `owner` already
    /// holds the maximum.
    pub async fn issue(&self, owner: &str, value: Vec<u8>) -> Result<String, Error> {
        if self.store.live(owner).await? >= self.max_live {
            return Err(Error::RateLimited { retry_after_secs: self.ttl.as_secs().max(1) });
        }
        let mut bytes = [0u8; 32];
        SystemRandom::new().fill(&mut bytes).map_err(Error::internal)?;
        let ticket = hex(&bytes);
        self.store.put(&hash(&ticket), owner, value, self.ttl).await?;
        Ok(ticket)
    }

    /// Use a ticket up and give back its value. `None` for one that is wrong, expired or already used (the three
    /// cannot be told apart); anything not shaped like a ticket never reaches the store.
    pub async fn redeem(&self, ticket: &str) -> Result<Option<Vec<u8>>, Error> {
        if !is_ticket(ticket) {
            return Ok(None);
        }
        self.store.take(&hash(ticket)).await
    }
}

/// Checks every [`TicketStore`] must pass; call it from your own tests with an empty store. The expiry check sleeps
/// for a tenth of a second on the calling thread.
///
/// # Panics
/// If the store misbehaves.
pub async fn ticket_conformance(store: &impl TicketStore) {
    const LONG: Duration = Duration::from_mins(1);
    store.put("a", "one", b"A".to_vec(), LONG).await.unwrap();
    store.put("b", "one", b"B".to_vec(), LONG).await.unwrap();
    assert_eq!(store.live("one").await.unwrap(), 2, "live tickets are counted");
    assert_eq!(store.live("two").await.unwrap(), 0, "per owner");
    assert_eq!(store.take("missing").await.unwrap(), None, "unknown hash");

    // Two takes polled in turn: a store that reads and then deletes hands the value out twice.
    let (mut first, mut second) = (pin!(store.take("a")), pin!(store.take("a")));
    let (mut one, mut two) = (None, None);
    poll_fn(|cx| {
        if one.is_none()
            && let Poll::Ready(value) = first.as_mut().poll(cx)
        {
            one = Some(value.unwrap());
        }
        if two.is_none()
            && let Poll::Ready(value) = second.as_mut().poll(cx)
        {
            two = Some(value.unwrap());
        }
        if one.is_some() && two.is_some() { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
    let got: Vec<Vec<u8>> = [one, two].into_iter().flatten().flatten().collect();
    assert_eq!(got, [b"A".to_vec()], "exactly one take wins");
    assert_eq!(store.live("one").await.unwrap(), 1, "a taken ticket no longer counts");

    store.put("short", "two", b"x".to_vec(), Duration::from_millis(40)).await.unwrap();
    sleep(Duration::from_millis(90));
    assert_eq!(store.live("two").await.unwrap(), 0, "expired tickets do not count");
    assert_eq!(store.take("short").await.unwrap(), None, "expired tickets are gone");
}
