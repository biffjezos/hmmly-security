//! Checks every store implementation must pass. Call them from your own tests:
//! `hmmly_auth_opaque::conformance::sessions(&my_store).await`.
//!
//! The expiry checks sleep for a few tens of milliseconds on the calling thread.

use std::{
    future::{Future, poll_fn},
    pin::pin,
    task::Poll,
    thread::sleep,
    time::Duration,
};

use crate::{AttemptStore, SessionStore};

const SHORT: Duration = Duration::from_millis(40);
const PAST_SHORT: Duration = Duration::from_millis(90);
const LONG: Duration = Duration::from_mins(1);

/// A [`SessionStore`] returns a value exactly once, keeps keys apart and honours the ttl.
///
/// # Panics
/// If the store misbehaves.
pub async fn sessions(store: &impl SessionStore) {
    store.put("a", b"one".to_vec(), LONG).await.unwrap();
    store.put("b", b"two".to_vec(), LONG).await.unwrap();
    assert_eq!(store.take("a").await.unwrap().as_deref(), Some(&b"one"[..]), "put then take");
    assert_eq!(store.take("a").await.unwrap(), None, "a value is returned once");
    assert_eq!(store.take("missing").await.unwrap(), None, "unknown key");
    assert_eq!(store.take("b").await.unwrap().as_deref(), Some(&b"two"[..]), "keys are independent");

    store.put("short", b"x".to_vec(), SHORT).await.unwrap();
    sleep(PAST_SHORT);
    assert_eq!(store.take("short").await.unwrap(), None, "expired values are gone");
}

/// An [`AttemptStore`] counts per key within a window, takes atomically up to a limit and forgets on `clear`.
///
/// # Panics
/// If the store misbehaves.
pub async fn attempts(store: &impl AttemptStore) {
    assert_eq!(store.count("k").await.unwrap(), 0, "unknown key counts zero");
    store.fail("k", LONG).await.unwrap();
    store.fail("k", LONG).await.unwrap();
    assert_eq!(store.count("k").await.unwrap(), 2, "failures accumulate");
    assert_eq!(store.count("other").await.unwrap(), 0, "keys are independent");
    store.clear("k").await.unwrap();
    assert_eq!(store.count("k").await.unwrap(), 0, "clear forgets");

    store.fail("w", SHORT).await.unwrap();
    sleep(PAST_SHORT);
    assert_eq!(store.count("w").await.unwrap(), 0, "the window expires");
    store.fail("w", LONG).await.unwrap();
    assert_eq!(store.count("w").await.unwrap(), 1, "a new window starts after expiry");

    assert!(store.take("t", 2, LONG).await.unwrap(), "under the limit");
    let (x, y) = both(store.take("t", 2, LONG), store.take("t", 2, LONG)).await;
    assert!(x.unwrap() != y.unwrap(), "exactly one of two concurrent takes gets the last place");
    assert_eq!(store.count("t").await.unwrap(), 2, "a refused take is not counted");
    assert!(!store.take("t0", 0, LONG).await.unwrap(), "a limit of 0 takes nothing");
    assert!(store.take("s", 1, SHORT).await.unwrap());
    sleep(PAST_SHORT);
    assert!(store.take("s", 1, LONG).await.unwrap(), "the window of a take expires");
}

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
