//! Failure and request counters, shared by lockouts (in `hmmly-auth-opaque`) and the [`Throttle`](crate::Throttle).

use std::{
    collections::HashMap,
    future::Future,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

use crate::Error;

/// Counts events per key within a window.
pub trait AttemptStore: Send + Sync {
    /// Events in the active window (0 if none or expired).
    fn count(&self, key: &str) -> impl Future<Output = Result<u32, Error>> + Send;
    /// Record an event; starts a new window of length `window` if none is active.
    fn fail(&self, key: &str, window: Duration) -> impl Future<Output = Result<(), Error>> + Send;
    /// Record an event only if fewer than `max` are in the active window, in ONE atomic step; `false` if not. A
    /// refused event is not recorded.
    fn take(&self, key: &str, max: u32, window: Duration) -> impl Future<Output = Result<bool, Error>> + Send;
    /// Forget the key (after a success).
    fn clear(&self, key: &str) -> impl Future<Output = Result<(), Error>> + Send;
    /// How long until the key's active window ends, if the store knows. Used for `Retry-After`; a store that
    /// cannot tell may keep the default, and callers then fall back to the full window.
    fn retry_after(&self, _key: &str) -> impl Future<Output = Result<Option<Duration>, Error>> + Send {
        async { Ok(None) }
    }
}

/// Lock a mutex, ignoring poisoning (the guarded data stays consistent: every critical section is a single map operation).
#[doc(hidden)]
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// In-memory counters with a window per key and a size cap, so a flood of distinct keys cannot grow memory
/// without bound (at the cap, new keys are refused with an internal error). Correct for one process.
#[derive(Debug)]
pub struct MemoryAttempts {
    counters: Mutex<HashMap<String, (u32, Instant)>>,
    capacity: usize,
}

impl MemoryAttempts {
    /// A store holding at most `capacity` live keys.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self { counters: Mutex::default(), capacity }
    }
}

impl MemoryAttempts {
    /// Record an event if fewer than `max` are active, under one lock.
    fn record(&self, key: &str, max: u32, window: Duration) -> Result<bool, Error> {
        let now = Instant::now();
        let mut counters = lock(&self.counters);
        counters.retain(|_, (_, ends)| *ends > now);
        let count = counters.get(key).map_or(0, |(n, _)| *n);
        if count >= max {
            return Ok(false);
        }
        if counters.len() >= self.capacity && !counters.contains_key(key) {
            return Err(Error::internal("attempt store is full"));
        }
        let ends = counters.get(key).map_or(now + window, |(_, ends)| *ends);
        counters.insert(key.to_owned(), (count.saturating_add(1), ends));
        Ok(true)
    }
}

impl Default for MemoryAttempts {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl AttemptStore for MemoryAttempts {
    async fn count(&self, key: &str) -> Result<u32, Error> {
        let now = Instant::now();
        Ok(lock(&self.counters).get(key).filter(|(_, ends)| *ends > now).map_or(0, |(n, _)| *n))
    }

    async fn fail(&self, key: &str, window: Duration) -> Result<(), Error> {
        self.record(key, u32::MAX, window).map(|_| ())
    }

    async fn take(&self, key: &str, max: u32, window: Duration) -> Result<bool, Error> {
        self.record(key, max, window)
    }

    async fn clear(&self, key: &str) -> Result<(), Error> {
        lock(&self.counters).remove(key);
        Ok(())
    }

    async fn retry_after(&self, key: &str) -> Result<Option<Duration>, Error> {
        let now = Instant::now();
        Ok(lock(&self.counters).get(key).and_then(|(_, ends)| ends.checked_duration_since(now)))
    }
}
