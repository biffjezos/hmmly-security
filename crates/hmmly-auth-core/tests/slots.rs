//! The session limit.

use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
    time::Duration,
};

use hmmly_auth_core::{Error, Slot, SlotRefused, SlotRequest, SlotStore, conformance, lock, open_slot};

#[derive(Default)]
struct Memory {
    slots: Mutex<HashMap<(String, usize), Slot<char>>>,
    revoked: Mutex<HashSet<String>>,
    /// Calls that fail, by name.
    broken: Option<&'static str>,
    /// Every claim is lost, as if others kept winning.
    contended: bool,
    revocations: Mutex<usize>,
    /// Revoking does nothing: the sessions stay live.
    stubborn: bool,
}

impl Memory {
    fn check(&self, call: &str) -> Result<(), Error> {
        if self.broken == Some(call) { Err(Error::internal("down")) } else { Ok(()) }
    }
}

impl SlotStore for Memory {
    type Tag = char;

    async fn load(&self, account: &str) -> Result<Vec<Slot<char>>, Error> {
        self.check("load")?;
        Ok(lock(&self.slots).iter().filter(|((a, _), _)| a == account).map(|(_, slot)| slot.clone()).collect())
    }

    async fn revoked_among(&self, jtis: &[String]) -> Result<HashSet<String>, Error> {
        self.check("revoked_among")?;
        let revoked = lock(&self.revoked);
        Ok(jtis.iter().filter(|jti| revoked.contains(*jti)).cloned().collect())
    }

    async fn claim(&self, account: &str, slot: &Slot<char>, replaces: Option<&str>) -> Result<bool, Error> {
        self.check("claim")?;
        let mut slots = lock(&self.slots);
        let key = (account.to_owned(), slot.k);
        if self.contended || slots.get(&key).map(|held| held.jti.as_str()) != replaces {
            return Ok(false);
        }
        slots.insert(key, slot.clone());
        Ok(true)
    }

    async fn revoke_all(&self, jtis: &[String]) -> Result<(), Error> {
        self.check("revoke_all")?;
        *lock(&self.revocations) += 1;
        if !self.stubborn {
            lock(&self.revoked).extend(jtis.iter().cloned());
        }
        Ok(())
    }
}

fn request(max: usize, jti: &str) -> SlotRequest<'_, char> {
    SlotRequest { account: "acct", max, tag: 'w', jti, tv: 1, iat: 100, now: 100, pending: Duration::from_mins(1) }
}

async fn open(store: &Memory, max: usize, jti: &str) -> Result<(), SlotRefused> {
    open_slot(store, &request(max, jti), |_| false).await
}

fn jtis(store: &Memory) -> Vec<String> {
    let mut all: Vec<String> = lock(&store.slots).values().map(|slot| slot.jti.clone()).collect();
    all.sort();
    all
}

#[tokio::test]
async fn an_atomic_store_conforms() {
    conformance::slots(&Memory::default(), 'w').await;
}

#[tokio::test]
async fn free_slots_are_taken_and_at_the_limit_every_session_is_ended_once() {
    let store = Memory::default();
    open(&store, 2, "a").await.unwrap();
    open(&store, 2, "b").await.unwrap();
    assert_eq!(*lock(&store.revocations), 0);
    open(&store, 2, "c").await.unwrap();
    assert_eq!(*lock(&store.revocations), 1);
    assert_eq!(*lock(&store.revoked), ["a".to_owned(), "b".to_owned()].into());
    assert_eq!(jtis(&store), ["b", "c"]);
}

#[tokio::test]
async fn a_dead_slot_is_reused_without_ending_anything() {
    let held = |tv, expires_at| Slot { k: 0, tag: 'w', jti: "old".to_owned(), tv, iat: 1, expires_at };
    for slot in [held(1, 100), held(0, 1000)] {
        let store = Memory::default();
        lock(&store.slots).insert(("acct".into(), 0), slot);
        open(&store, 1, "new").await.unwrap();
        assert_eq!((jtis(&store), *lock(&store.revocations)), (vec!["new".to_owned()], 0));
    }
    let store = Memory::default();
    lock(&store.slots).insert(("acct".into(), 0), held(1, 1000));
    open_slot(&store, &request(1, "new"), |slot| slot.tag == 'w').await.unwrap();
    assert_eq!(*lock(&store.revocations), 0, "the application's own reason frees the slot");
}

#[tokio::test]
async fn nothing_opens_when_the_limit_is_zero_the_store_fails_or_the_race_is_lost() {
    let store = Memory::default();
    assert_eq!(open(&store, 0, "a").await, Err(SlotRefused::Limit));
    assert_eq!(*lock(&store.revocations), 0);

    for call in ["load", "revoked_among", "claim", "revoke_all"] {
        let store = Memory { broken: Some(call), ..Memory::default() };
        let full = Slot { k: 0, tag: 'w', jti: "old".to_owned(), tv: 1, iat: 1, expires_at: 1000 };
        if call == "revoke_all" {
            lock(&store.slots).insert(("acct".into(), 0), full);
        }
        assert!(matches!(open(&store, 1, "a").await, Err(SlotRefused::Store(_))), "{call}");
        assert!(!jtis(&store).contains(&"a".to_owned()), "{call}");
    }

    let store = Memory { contended: true, ..Memory::default() };
    assert_eq!(open(&store, 1, "a").await, Err(SlotRefused::Busy));

    // Ending the old sessions did not make room: refused, and only one attempt to end them.
    let store = Memory { stubborn: true, ..Memory::default() };
    open(&store, 1, "a").await.unwrap();
    assert_eq!(open(&store, 1, "b").await, Err(SlotRefused::Limit));
    assert_eq!(*lock(&store.revocations), 1);

    let overflow = SlotRequest { now: u64::MAX, ..request(1, "a") };
    let refused = open_slot(&Memory::default(), &overflow, |_| false).await;
    assert!(matches!(refused, Err(SlotRefused::Store(_))));
}
