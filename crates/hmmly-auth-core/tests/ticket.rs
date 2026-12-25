//! One-time tickets.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use hmmly_auth_core::{Error, TicketStore, Tickets, is_ticket, lock, ticket_conformance};

type Row = (String, Vec<u8>, Instant);

#[derive(Default)]
struct Memory(Mutex<HashMap<String, Row>>);

impl TicketStore for &Memory {
    async fn put(&self, hash: &str, owner: &str, value: Vec<u8>, ttl: Duration) -> Result<(), Error> {
        lock(&self.0).insert(hash.to_owned(), (owner.to_owned(), value, Instant::now() + ttl));
        Ok(())
    }

    async fn take(&self, hash: &str) -> Result<Option<Vec<u8>>, Error> {
        Ok(lock(&self.0).remove(hash).filter(|(_, _, ends)| *ends > Instant::now()).map(|(_, value, _)| value))
    }

    async fn live(&self, owner: &str) -> Result<u64, Error> {
        let now = Instant::now();
        Ok(lock(&self.0).values().filter(|(o, _, ends)| o == owner && *ends > now).count() as u64)
    }
}

const TTL: Duration = Duration::from_secs(30);

#[tokio::test]
async fn a_store_that_takes_atomically_conforms() {
    ticket_conformance(&&Memory::default()).await;
}

#[tokio::test]
async fn a_ticket_is_random_works_once_and_only_its_hash_is_stored() {
    let memory = Memory::default();
    let tickets = Tickets::new(&memory, TTL, 3);
    let a = tickets.issue("acct", b"session".to_vec()).await.unwrap();
    let b = tickets.issue("acct", b"other".to_vec()).await.unwrap();
    assert!(is_ticket(&a) && is_ticket(&b));
    assert_ne!(a, b);
    for (hash, (_, value, _)) in lock(&memory.0).iter() {
        assert!(is_ticket(hash) && *hash != a && *hash != b);
        assert!(value != a.as_bytes() && value != b.as_bytes());
    }
    assert_eq!(tickets.redeem(&a).await.unwrap().as_deref(), Some(&b"session"[..]));
    assert_eq!(tickets.redeem(&a).await.unwrap(), None);
    assert_eq!(tickets.redeem(&"0".repeat(64)).await.unwrap(), None);
}

#[tokio::test]
async fn an_owner_holds_at_most_the_maximum() {
    let memory = Memory::default();
    let tickets = Tickets::new(&memory, TTL, 3);
    let mut issued = Vec::new();
    for _ in 0..3 {
        issued.push(tickets.issue("acct", Vec::new()).await.unwrap());
    }
    assert_eq!(tickets.issue("acct", Vec::new()).await, Err(Error::RateLimited { retry_after_secs: 30 }));
    tickets.issue("someone else", Vec::new()).await.unwrap();
    tickets.redeem(&issued[0]).await.unwrap();
    tickets.issue("acct", Vec::new()).await.unwrap();
}

#[test]
fn only_64_lowercase_hex_characters_are_a_ticket() {
    assert!(is_ticket(&"a".repeat(64)));
    for bad in [
        "",
        "abc",
        &"a".repeat(63),
        &"a".repeat(65),
        &"A".repeat(64),
        &"g".repeat(64),
        &format!("{}\n", "a".repeat(63)),
    ] {
        assert!(!is_ticket(bad), "{bad:?}");
    }
}
