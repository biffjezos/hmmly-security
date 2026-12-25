//! Checks every store implementation must pass. Call them from your own tests:
//! `hmmly_auth_core::conformance::tickets(&my_store).await`.
//!
//! The expiry check sleeps for a tenth of a second on the calling thread.

use std::{
    future::{Future, poll_fn},
    pin::pin,
    task::Poll,
    thread::sleep,
    time::Duration,
};

use crate::TicketStore;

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
