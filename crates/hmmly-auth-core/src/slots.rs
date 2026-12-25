//! The session limit: an account holds at most `max` live sessions, each in a numbered slot. A new login takes a free
//! or dead slot; at the limit every session of the account is revoked, once, and the slot is taken then.
//!
//! A slot is claimed pending (it expires after [`SlotRequest::pending`]) before the token is signed, so a crash leaves
//! no lasting slot without a session. After [`open_slot`] returns, sign the token with the request's `jti` and extend
//! the slot to the token's expiry in your store; if signing fails, release it.

use std::{collections::HashSet, future::Future, time::Duration};

use crate::Error;

/// How many times a lost race is planned again before the login is refused as busy.
const MAX_ATTEMPTS: usize = 4;

/// One held session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot<T> {
    /// The slot's number within the account, from 0.
    pub k: usize,
    /// What the application needs to know about the session, for example the channel it lives on.
    pub tag: T,
    /// The session's token id.
    pub jti: String,
    /// The account's token version when the token was issued.
    pub tv: u32,
    /// When the token was issued (seconds since the epoch).
    pub iat: u64,
    /// When the slot stops counting.
    pub expires_at: u64,
}

/// Storage for slots and revocations. Every implementation must pass `conformance::slots` (feature `conformance`).
pub trait SlotStore: Send + Sync {
    /// The application's data on a slot.
    type Tag: Clone + Send + Sync;

    /// The slots `account` holds.
    fn load(&self, account: &str) -> impl Future<Output = Result<Vec<Slot<Self::Tag>>, Error>> + Send;
    /// Which of these token ids are revoked.
    fn revoked_among(&self, jtis: &[String]) -> impl Future<Output = Result<HashSet<String>, Error>> + Send;
    /// Write `slot` at `(account, slot.k)` in ONE atomic step, only if the occupant there is still `replaces`
    /// (`None`: no slot there). `Ok(false)` if not: someone else got there first.
    fn claim(
        &self,
        account: &str,
        slot: &Slot<Self::Tag>,
        replaces: Option<&str>,
    ) -> impl Future<Output = Result<bool, Error>> + Send;
    /// Revoke every one of these token ids, all or an error.
    fn revoke_all(&self, jtis: &[String]) -> impl Future<Output = Result<(), Error>> + Send;
}

/// The new session asking for a slot.
#[derive(Debug, Clone)]
pub struct SlotRequest<'a, T> {
    /// The account.
    pub account: &'a str,
    /// How many live sessions the account may hold; 0 refuses every login.
    pub max: usize,
    /// Stored on the slot.
    pub tag: T,
    /// The token id the session's token will carry.
    pub jti: &'a str,
    /// The account's current token version: slots of another version are dead.
    pub tv: u32,
    /// Issue time of the token (seconds since the epoch).
    pub iat: u64,
    /// The current time (seconds since the epoch).
    pub now: u64,
    /// How long the claim lasts until it is extended.
    pub pending: Duration,
}

/// Why no session was opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotRefused {
    /// The account holds its limit of live sessions.
    Limit,
    /// The store failed; nothing was opened.
    Store(Error),
    /// Parallel logins kept winning the slots.
    Busy,
}

impl From<Error> for SlotRefused {
    fn from(error: Error) -> Self {
        Self::Store(error)
    }
}

/// The lowest usable slot and the dead occupant to replace there, or `None` if all `max` are live. Slots numbered
/// `max` and above (the limit was lowered) neither count nor block.
fn free<T>(max: usize, slots: &[Slot<T>], dead: impl Fn(&Slot<T>) -> bool) -> Option<(usize, Option<&str>)> {
    (0..max).find_map(|k| match slots.iter().find(|slot| slot.k == k) {
        None => Some((k, None)),
        Some(slot) => dead(slot).then_some((k, Some(slot.jti.as_str()))),
    })
}

/// Take a slot for a new session, pending. A slot is dead when it has expired, is of another token version, is
/// revoked, or `also_dead` says so (which can only free more slots, never keep one alive).
///
/// # Errors
/// [`SlotRefused`]: any store error refuses.
pub async fn open_slot<S: SlotStore>(
    store: &S,
    request: &SlotRequest<'_, S::Tag>,
    also_dead: impl Fn(&Slot<S::Tag>) -> bool + Send + Sync,
) -> Result<(), SlotRefused> {
    if request.max == 0 {
        return Err(SlotRefused::Limit);
    }
    let expires_at = request
        .now
        .checked_add(request.pending.as_secs())
        .ok_or_else(|| Error::internal("the slot expiry overflows"))?;
    let mut ended = false;
    for _ in 0..MAX_ATTEMPTS {
        let slots = store.load(request.account).await?;
        let jtis: Vec<String> = slots.iter().map(|slot| slot.jti.clone()).collect();
        let revoked = store.revoked_among(&jtis).await?;
        let dead = |slot: &Slot<S::Tag>| {
            slot.expires_at <= request.now || slot.tv != request.tv || revoked.contains(&slot.jti) || also_dead(slot)
        };
        let Some((k, replaces)) = free(request.max, &slots, dead) else {
            if ended {
                return Err(SlotRefused::Limit);
            }
            // Every session of the account goes, then the plan is made again.
            store.revoke_all(&jtis).await?;
            ended = true;
            continue;
        };
        let slot = Slot {
            k,
            tag: request.tag.clone(),
            jti: request.jti.to_owned(),
            tv: request.tv,
            iat: request.iat,
            expires_at,
        };
        if store.claim(request.account, &slot, replaces).await? {
            return Ok(());
        }
    }
    Err(SlotRefused::Busy)
}
