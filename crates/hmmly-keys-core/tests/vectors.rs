//! Known-answer vectors from docs/design-b2.md section 6, plus the state machine and malformed input.
use hmmly_keys_core::{Error, KeyRef, Observation, accept_change, fingerprint, mark_verified, observe};

fn key_a() -> Vec<u8> {
    (0..=64).collect()
}
fn key_b() -> Vec<u8> {
    (100..=164).collect()
}
fn key_b_flipped() -> Vec<u8> {
    let mut k = key_b();
    k[0] ^= 1;
    k
}
fn unicode_key() -> Vec<u8> {
    let mut k = vec![4u8];
    k.extend(1..=64u8);
    k
}
fn fp(a: (&str, &[u8]), b: (&str, &[u8])) -> String {
    fingerprint(KeyRef { account: a.0, key: a.1 }, KeyRef { account: b.0, key: b.1 }).unwrap().digits()
}

const P1: &str = "hk1:44ec37c2b2c8eaa526fd6235f2d753c66daed8e44c83fc98b81b0c22667cb44d:u";
const P2: &str = "hk1:44ec37c2b2c8eaa526fd6235f2d753c66daed8e44c83fc98b81b0c22667cb44d:v";

#[test]
fn fingerprint_vectors() {
    let (a, b, bf, u) = (key_a(), key_b(), key_b_flipped(), unicode_key());
    let alice = ("alice-id", a.as_slice());
    let bob = ("bob-id", b.as_slice());
    assert_eq!(fp(alice, bob), "6464 9787 4274 8374 5348 2607 9570 2961"); // F1
    let f = fingerprint(KeyRef { account: "alice-id", key: &a }, KeyRef { account: "bob-id", key: &b }).unwrap();
    let hex = f.digest().iter().fold(String::new(), |acc, x| acc + &format!("{x:02x}"));
    assert_eq!(hex, "31bc30a86227a5ee933b93a5379c37d15f8049f87d7db08e2b0a3321903adeb1");
    assert_eq!(fp(bob, alice), fp(alice, bob)); // F2
    assert_eq!(fp(alice, ("bob-id", &bf)), "1747 6144 8974 2890 0402 7323 8919 4618"); // F3
    assert_eq!(fp(alice, ("ab", b"c")), "5214 4607 0049 1442 1633 2436 8984 7791"); // F4
    assert_eq!(fp(alice, ("a", b"bc")), "0870 9888 9047 0369 7612 7149 1574 0786"); // F5
    assert_eq!(fp(("zoë-ü", &u), bob), "1592 0419 4607 9897 1536 3110 7588 1360"); // F6
}

#[test]
fn pin_vectors() {
    let (b, bf) = (key_b(), key_b_flipped());
    assert_eq!(observe(None, "alice-id", "bob-id", &b), Ok((Observation::First, Some(P1.into()))));
    assert_eq!(mark_verified(P1, "alice-id", "bob-id", &b).unwrap(), P2);
    assert_eq!(
        accept_change("carol-id", "bob-id", &b).unwrap(),
        "hk1:896b92f551892b1d148bd1f1b7d334951d980f161d4960265c180a37f5611e5f:u"
    ); // P3
    assert_eq!(
        accept_change("alice-id", "bob-id", &bf).unwrap(),
        "hk1:3e7dd3a40c396fa0fcba84cc3be99a0a28685c4b5a5d00aa0943cb91335f754e:u"
    ); // A1
}

#[test]
fn state_machine() {
    let (b, bf) = (key_b(), key_b_flipped());
    assert_eq!(observe(Some(P1), "alice-id", "bob-id", &b), Ok((Observation::Same { verified: false }, None)));
    assert_eq!(observe(Some(P2), "alice-id", "bob-id", &b), Ok((Observation::Same { verified: true }, None)));
    assert_eq!(
        observe(Some(P1), "alice-id", "bob-id", &bf),
        Ok((Observation::Changed { previous_verified: false }, None))
    );
    assert_eq!(
        observe(Some(P2), "alice-id", "bob-id", &bf),
        Ok((Observation::Changed { previous_verified: true }, None))
    );
    assert_eq!(
        observe(Some(P1), "carol-id", "bob-id", &b),
        Ok((Observation::Changed { previous_verified: false }, None))
    );
    assert_eq!(mark_verified(P1, "alice-id", "bob-id", &bf), Err(Error::KeyMismatch));
    assert_eq!(mark_verified(P1, "carol-id", "bob-id", &b), Err(Error::KeyMismatch));
}

#[test]
fn empty_inputs() {
    let b = key_b();
    let ok = KeyRef { account: "x", key: &b };
    assert_eq!(fingerprint(KeyRef { account: "", key: &b }, ok).unwrap_err(), Error::EmptyAccount);
    assert_eq!(fingerprint(ok, KeyRef { account: "y", key: &[] }).unwrap_err(), Error::EmptyKey);
    assert_eq!(observe(None, "", "bob", &b).unwrap_err(), Error::EmptyAccount);
    assert_eq!(observe(None, "a", "", &b).unwrap_err(), Error::EmptyAccount);
    assert_eq!(observe(None, "a", "b", &[]).unwrap_err(), Error::EmptyKey);
    assert_eq!(accept_change("a", "b", &[]).unwrap_err(), Error::EmptyKey);
    assert_eq!(mark_verified(P1, "a", "b", &[]).unwrap_err(), Error::EmptyKey);
}

#[test]
fn malformed_pins_are_bad_pin() {
    let b = key_b();
    let good = &P1["hk1:".len()..];
    let hex = &good[..64];
    let bad = [
        String::new(),
        "hk1:".into(),
        format!("hk2:{hex}:u"),
        format!("hk1:{}:u", &hex[..63]),
        format!("hk1:{hex}0:u"),
        format!("hk1:{hex}:x"),
        format!("hk1:{hex}:"),
        format!("hk1:{hex}"),
        format!("hk1:{}:u", hex.to_uppercase()),
        format!("hk1:{}g:u", &hex[..63]),
        format!("hk1:{hex}:u:u"),
    ];
    for pin in &bad {
        assert_eq!(observe(Some(pin), "alice-id", "bob-id", &b).unwrap_err(), Error::BadPin, "{pin}");
        assert_eq!(mark_verified(pin, "alice-id", "bob-id", &b).unwrap_err(), Error::BadPin, "{pin}");
    }
}

#[test]
fn digits_format_and_no_panic() {
    // Deterministic pseudo-random sweep: never panics, always 8 groups of 4 digits.
    let mut state = 0x1234_5678_9abc_def0_u64;
    for len in 1..200usize {
        let key: Vec<u8> = (0..len)
            .map(|_| {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                (state >> 56) as u8
            })
            .collect();
        let d = fp(("a", &key), ("b", &key));
        let groups: Vec<&str> = d.split(' ').collect();
        assert_eq!(groups.len(), 8);
        assert!(groups.iter().all(|g| g.len() == 4 && g.bytes().all(|c| c.is_ascii_digit())));
        let _ = observe(Some(&String::from_utf8_lossy(&key)), "a", "b", &key);
    }
}
