//! Checks every store implementation must pass. Call them from your own tests:
//! `hmmly_auth_core::conformance::tickets(&my_store).await`.
//!
//! The ticket expiry check sleeps for a tenth of a second on the calling thread.

use std::{
    future::{Future, poll_fn},
    pin::pin,
    task::Poll,
    thread::sleep,
    time::Duration,
};

use crate::{Slot, SlotStore, TicketStore};

/// Run two futures polled in turn, so that an operation made of several steps interleaves with itself.
async fn both<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let (mut a, mut b) = (pin!(a), pin!(b));
    let (mut one, mut two) = (None, None);
    poll_fn(|cx| {
        if one.is_none()
            && let Poll::Ready(value) = a.as_mut().poll(cx)
        {
            one = Some(value);
        }
        if two.is_none()
            && let Poll::Ready(value) = b.as_mut().poll(cx)
        {
            two = Some(value);
        }
        match (one.take(), two.take()) {
            (Some(x), Some(y)) => Poll::Ready((x, y)),
            (x, y) => {
                (one, two) = (x, y);
                Poll::Pending
            }
        }
    })
    .await
}

/// Checks every [`TicketStore`] must pass, given an empty one.
///
/// # Panics
/// If the store misbehaves.
pub async fn tickets(store: &impl TicketStore) {
    const LONG: Duration = Duration::from_mins(1);
    store.put("a", "one", b"A".to_vec(), LONG).await.unwrap();
    store.put("b", "one", b"B".to_vec(), LONG).await.unwrap();
    assert_eq!(store.live("one").await.unwrap(), 2, "live tickets are counted");
    assert_eq!(store.live("two").await.unwrap(), 0, "per owner");
    assert_eq!(store.take("missing").await.unwrap(), None, "unknown hash");

    // A store that reads and then deletes hands the value out twice.
    let (one, two) = both(store.take("a"), store.take("a")).await;
    let got: Vec<Vec<u8>> = [one.unwrap(), two.unwrap()].into_iter().flatten().collect();
    assert_eq!(got, [b"A".to_vec()], "exactly one take wins");
    assert_eq!(store.live("one").await.unwrap(), 1, "a taken ticket no longer counts");

    store.put("short", "two", b"x".to_vec(), Duration::from_millis(40)).await.unwrap();
    sleep(Duration::from_millis(90));
    assert_eq!(store.live("two").await.unwrap(), 0, "expired tickets do not count");
    assert_eq!(store.take("short").await.unwrap(), None, "expired tickets are gone");
}

/// Checks every [`SlotStore`] must pass, given an empty one and any tag.
///
/// # Panics
/// If the store misbehaves.
pub async fn slots<S: SlotStore>(store: &S, tag: S::Tag)
where
    S::Tag: PartialEq + std::fmt::Debug,
{
    let slot =
        |k, jti: &str| Slot { k, tag: tag.clone(), jti: jti.to_owned(), tv: 3, iat: 10, expires_at: 4_000_000_000 };
    let held = async |account: &str| {
        let mut all = store.load(account).await.unwrap();
        all.sort_by_key(|slot| slot.k);
        all
    };
    let claim = async |account: &str, k, jti: &str, replaces: Option<&str>| {
        store.claim(account, &slot(k, jti), replaces).await.unwrap()
    };

    assert_eq!(held("a").await, [], "a new account holds nothing");
    assert!(claim("a", 0, "first", None).await, "an empty slot is claimed");
    assert!(!claim("a", 0, "second", None).await, "a held slot is not empty");
    assert!(!claim("a", 0, "second", Some("other")).await, "another occupant is not replaced");
    assert!(!claim("a", 1, "second", Some("first")).await, "there is nothing to replace in an empty slot");
    assert!(claim("a", 0, "second", Some("first")).await, "the named occupant is replaced");
    assert_eq!(held("a").await, [slot(0, "second")], "what was written is read back");
    assert_eq!(held("b").await, [], "accounts are independent");

    let (x, y) = both(claim("a", 1, "x", None), claim("a", 1, "y", None)).await;
    assert!(x != y, "exactly one of two claims of an empty slot wins");
    let (x, y) = both(claim("a", 0, "x0", Some("second")), claim("a", 0, "y0", Some("second"))).await;
    assert!(x != y, "exactly one of two replacements of one occupant wins");
    assert_eq!(held("a").await.len(), 2);

    let ids = ["x0".to_owned(), "unknown".to_owned()];
    assert!(store.revoked_among(&ids).await.unwrap().is_empty());
    store.revoke_all(&ids[..1]).await.unwrap();
    assert_eq!(store.revoked_among(&ids).await.unwrap(), [ids[0].clone()].into(), "only what was revoked");
}
