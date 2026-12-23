//! B1 known-answer vectors from docs/design-b1.md section 6, plus tamper, downgrade and misuse tests.
//! Run with `cargo test -p hmmly-keys-core --features deterministic`.
#![cfg(feature = "deterministic")]
use hmmly_keys_core::wrap::{CEILING, CURRENT, Error, FLOOR, Params, needs_rewrap, unwrap, wrap, wrap_with};

fn pkcs8() -> Vec<u8> {
    (1..=138).collect()
}
fn export_key() -> Vec<u8> {
    (0..64).collect()
}
fn salt() -> [u8; 16] {
    core::array::from_fn(|i| 16 + u8::try_from(i).unwrap())
}
fn nonce() -> [u8; 12] {
    core::array::from_fn(|i| 32 + u8::try_from(i).unwrap())
}
const PW: &[u8] = b"correct horse battery staple";

const W1: &str = "hw1:AQABAAAAAAADAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKitRdDcMLn1kZKdaQZGJynTqGfPNJR0MRN5Q0vucd/GzWvUYDXtBhRuJDejjst3fWk2I4pCx8VAHhi186vW7KQchWnCYOiPc5//wpNbHjGNy3EU1ySPviTRc6cPuwXoK6nD2qbxfYC7XtXMVFIhroec/XaD9SK0fBqXNqrbVpgYM6cw14HdhzcPZKDx7d8Dm9G61LHrYHHhBuJzW";
const W2: &str = "hw1:AQAAgAAAAAACAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKisVR3ZKFp8cmwVVlbm2xLN6xpCAzDH96fK5biwpXJ3Pw2bwPwAY3HgmVfzLo8jFLBdSzEbqx6SrX0GkVPhon4vr78/W5z/g58IfZEOSTZ89mEVvTvnWvp3INR/UVjNwPJUxe1A8PCFYF4q6vIV9lVAm1u8GR8TCDGJcAXPejs5jkd5SsYknV+MVQOGRn123bwUxwMZ9WXjp6ZWD";
const W3: &str = "hw1:AQAAgAAAAAACAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKisKNN1FINlIorDFpO+u9pGFoIpp2ob7h3gzVthpWYWeHJEjWjQwMMLkaeDwrMAAfS4y7QT65BqZ58iYqBdwcA0V+8mluo4LtJUJ7KkbbiGvo+1nBvq5dLjzkdfCI85Se1CTGa7bEmFuzAB+HxU+PW1bLFQjNKufFLnUtrtGOCH6H8IFzo83vpUXHk/zjxjnrDHAxM5jJknXR3hw";
const W4: &str = "hw1:AQAAgAAAAAACAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKitKRqq9vpPbfRhbrRAOHnqt+8DzJe/OL0Chir9bLdfnagcQiMbSrdm2OUJ1Ded10IpQgklbRC74Ot4AsppwTJgkrR9aZ1JRpUBBrz4ux6rNhOf5zQQuyTFGt3EJG8oPX8Wl3WBzWaFHHf7PuGcKlyfLwAe6h9yvC4jeO8Mf+kA6L7/vFKuxpc7XzZA64ISIl3aP4Md4aSw6ZkvR";
const W5: &str = "hw1:AQAAgAAAAAACAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKiuUTX79FWGseaSZyGtLm90+1OKPVltY+i7er/cebLIi/9Z0sgeTm6hqP2L3fXZvSmhwZMZ+dCl+L+z9vJt2OuoUdD65iO8Bkcis2adV9lwp/qG+5yQyHTxyK+VLJgH7x/gtAYjO/ipIn+jwhT/t2jxyUQLpXvFGnz8MLAsiiFmjrgo+Rkz3Ow501N39X8MdFwN0tn8iVDNzn/B1";
const W6: &str = "hw1:AQAAgAAAAAACAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKisBmxMhsLSi3joLIdto+FbKxNf2s+C5eRb+fmAgmQ6mEaQylTgMPmWeMobqNSDnG4pYmc5V63UAEQxpPHfFpQe5vmZJNPr9+9CRiDtA/4kG2lSAQneTTyf2F42M+RzmcAZU95z4HnlypxTlUSyuFVfwZa2Y6grsfpjlw1tBb8uVirn0yy2fF3X1ris+gM1Uy4FVJYOjVc+NUtLz";
const W7: &str = "hw1:AQACAAAAAAADAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKitnrSnPhVy6X2LZnsHc5CPVWrnIMqI+4EhdLcFOiZvktO64xpNz/IEUqkTa/iFQs1zyuKb+4s1ovhmoZdqVpnZZg8r1BesyKjB+sumXWr5NTr9dnS/XM2BJqtBkfgzwdctuX3GxRowfrZ/S4A6JPX4RxPuD28TcwpEkSEBa+MKTsPN0KD0FDUx8Lmg2eGWOGbeDnQqz8IZWKGmW";

#[test]
fn known_answer_vectors() {
    assert_eq!(
        wrap_with(&pkcs8(), PW, &export_key(), "alice-id", Params { m: 65_536, t: 3, p: 1 }, salt(), nonce()).unwrap(),
        W1,
        "W1"
    );
    assert_eq!(wrap_with(&pkcs8(), PW, &export_key(), "alice-id", CURRENT, salt(), nonce()).unwrap(), W7, "W7");
    assert_eq!(unwrap(W7, PW, &export_key(), "alice-id").unwrap().as_slice(), pkcs8().as_slice(), "W7 unwrap");
    assert_eq!(unwrap(W1, PW, &export_key(), "alice-id").unwrap().as_slice(), pkcs8().as_slice(), "W1 unwrap");
    assert_eq!(wrap_with(&pkcs8(), PW, &export_key(), "alice-id", FLOOR, salt(), nonce()).unwrap(), W2, "W2");
    assert_eq!(unwrap(W2, PW, &export_key(), "alice-id").unwrap().as_slice(), pkcs8().as_slice(), "W2 unwrap");
    assert_eq!(wrap_with(&pkcs8(), PW, &export_key(), "bob-id", FLOOR, salt(), nonce()).unwrap(), W3, "W3");
    assert_eq!(unwrap(W3, PW, &export_key(), "bob-id").unwrap().as_slice(), pkcs8().as_slice(), "W3 unwrap");
    assert_eq!(
        wrap_with(&pkcs8(), b"another password", &export_key(), "alice-id", FLOOR, salt(), nonce()).unwrap(),
        W4,
        "W4"
    );
    assert_eq!(
        unwrap(W4, b"another password", &export_key(), "alice-id").unwrap().as_slice(),
        pkcs8().as_slice(),
        "W4 unwrap"
    );
    assert_eq!(
        wrap_with(&pkcs8(), PW, &(1..=64).collect::<Vec<u8>>(), "alice-id", FLOOR, salt(), nonce()).unwrap(),
        W5,
        "W5"
    );
    assert_eq!(
        unwrap(W5, PW, &(1..=64).collect::<Vec<u8>>(), "alice-id").unwrap().as_slice(),
        pkcs8().as_slice(),
        "W5 unwrap"
    );
    assert_eq!(
        wrap_with(&pkcs8(), "pässwörd-日本".as_bytes(), &export_key(), "zoë-ü", FLOOR, salt(), nonce()).unwrap(),
        W6,
        "W6"
    );
    assert_eq!(
        unwrap(W6, "pässwörd-日本".as_bytes(), &export_key(), "zoë-ü").unwrap().as_slice(),
        pkcs8().as_slice(),
        "W6 unwrap"
    );
}

#[test]
fn wrong_inputs_are_indistinguishable() {
    let ek = export_key();
    assert_eq!(unwrap(W2, b"wrong", &ek, "alice-id").unwrap_err(), Error::DecryptFailed);
    assert_eq!(unwrap(W2, PW, &ek, "bob-id").unwrap_err(), Error::DecryptFailed);
    assert_eq!(unwrap(W2, PW, &[7u8; 64], "alice-id").unwrap_err(), Error::DecryptFailed);
    // A blob made for another account does not open under this one (binding), and vice versa.
    assert_eq!(unwrap(W3, PW, &ek, "alice-id").unwrap_err(), Error::DecryptFailed);
}

#[test]
fn random_wrap_roundtrips_and_differs() {
    let ek = export_key();
    let a = wrap(&pkcs8(), PW, &ek, "alice-id").unwrap();
    let b = wrap(&pkcs8(), PW, &ek, "alice-id").unwrap();
    assert_ne!(a, b, "fresh salt and nonce every time");
    assert_eq!(unwrap(&a, PW, &ek, "alice-id").unwrap().as_slice(), pkcs8().as_slice());
    assert_eq!(needs_rewrap(&a), Ok(false));
}

fn flip_base64_byte(blob: &str, index: usize) -> String {
    use base64::Engine as _;
    let mut raw = base64::engine::general_purpose::STANDARD.decode(&blob[4..]).unwrap();
    raw[index] ^= 1;
    format!("hw1:{}", base64::engine::general_purpose::STANDARD.encode(raw))
}

#[test]
fn every_byte_of_the_blob_is_authenticated() {
    let ek = export_key();
    let raw_len = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.decode(&W2[4..]).unwrap().len()
    };
    for i in 0..raw_len {
        let tampered = flip_base64_byte(W2, i);
        let result = unwrap(&tampered, PW, &ek, "alice-id");
        assert!(result.is_err(), "flipping byte {i} must fail");
    }
}

#[test]
fn downgrade_and_ceiling_are_refused_before_work() {
    let ek = export_key();
    // Param bytes: 1..5 = m, 5..9 = t, 9..13 = p. Write weaker/stronger values with a valid base64 body.
    let set = |m: u32, t: u32, p: u32| {
        use base64::Engine as _;
        let mut raw = base64::engine::general_purpose::STANDARD.decode(&W2[4..]).unwrap();
        raw[1..5].copy_from_slice(&m.to_be_bytes());
        raw[5..9].copy_from_slice(&t.to_be_bytes());
        raw[9..13].copy_from_slice(&p.to_be_bytes());
        format!("hw1:{}", base64::engine::general_purpose::STANDARD.encode(raw))
    };
    for (blob, want) in [
        (set(FLOOR.m - 1, FLOOR.t, 1), Error::ParamsBelowMinimum),
        (set(FLOOR.m, FLOOR.t - 1, 1), Error::ParamsBelowMinimum),
        (set(FLOOR.m, FLOOR.t, 0), Error::ParamsBelowMinimum),
        (set(8, 1, 1), Error::ParamsBelowMinimum),
        (set(CEILING.m + 1, FLOOR.t, 1), Error::ParamsAboveMaximum),
        (set(FLOOR.m, CEILING.t + 1, 1), Error::ParamsAboveMaximum),
        (set(FLOOR.m, FLOOR.t, 2), Error::ParamsAboveMaximum),
        (set(u32::MAX, u32::MAX, u32::MAX), Error::ParamsAboveMaximum),
    ] {
        assert_eq!(unwrap(&blob, PW, &ek, "alice-id").unwrap_err(), want);
        assert_eq!(needs_rewrap(&blob).unwrap_err(), want);
    }
}

/// A blob with valid header parameters and `n` decoded bytes in total (zero padding after the header).
fn blob_of_len(n: usize) -> String {
    use base64::Engine as _;
    let mut raw = base64::engine::general_purpose::STANDARD.decode(&W2[4..]).unwrap();
    raw.resize(n, 7);
    format!("hw1:{}", base64::engine::general_purpose::STANDARD.encode(raw))
}

#[test]
fn total_length_bounds_and_hostile_size() {
    let ek = export_key();
    for n in [57usize, 16_442] {
        assert_eq!(unwrap(&blob_of_len(n), PW, &ek, "alice-id").unwrap_err(), Error::BadBlob, "{n}");
    }
    for n in [58usize, 16_441] {
        assert_eq!(unwrap(&blob_of_len(n), PW, &ek, "alice-id").unwrap_err(), Error::DecryptFailed, "{n}");
    }
    // A multi-megabyte string is refused before it is decoded.
    let huge = format!("hw1:{}", "A".repeat(8 * 1024 * 1024));
    assert_eq!(unwrap(&huge, PW, &ek, "alice-id").unwrap_err(), Error::BadBlob);
    assert_eq!(needs_rewrap(&huge).unwrap_err(), Error::BadBlob);
}

#[test]
fn account_and_password_are_bounded() {
    let ek = export_key();
    let k = pkcs8();
    assert_eq!(wrap(&k, PW, &ek, &"a".repeat(1025)).unwrap_err(), Error::InputTooLarge);
    assert_eq!(wrap(&k, &vec![b'x'; 4097], &ek, "a").unwrap_err(), Error::InputTooLarge);
    assert_eq!(unwrap(W2, PW, &ek, &"a".repeat(1025)).unwrap_err(), Error::InputTooLarge);
}

#[test]
fn needs_rewrap_below_current() {
    // W1 (64 MiB, t=3) was the previous current setting and must now be re-wrapped.
    assert_eq!(needs_rewrap(W1), Ok(true));
    assert_eq!(needs_rewrap(W2), Ok(true));
    assert_eq!(needs_rewrap(W7), Ok(false));
}

#[test]
fn malformed_blobs_are_bad_blob() {
    let ek = export_key();
    let bad = [
        String::new(),
        "hw1:".into(),
        "hw2:AAAA".into(),
        W2.replacen("hw1:", "hw1: ", 1),
        W2[..W2.len() - 4].to_string(),
        format!("{W2}A"),
        W2.trim_end_matches('=').to_string() + "=",
        "hw1:@@@@".into(),
        format!("hw1:{}", "A".repeat(40_000)),
    ];
    for blob in &bad {
        let e = unwrap(blob, PW, &ek, "alice-id").unwrap_err();
        assert!(
            matches!(e, Error::BadBlob | Error::ParamsBelowMinimum | Error::ParamsAboveMaximum | Error::DecryptFailed),
            "{blob:.20}: {e:?}"
        );
    }
    // Version byte other than 1.
    assert_eq!(unwrap(&flip_base64_byte(W2, 0), PW, &ek, "alice-id").unwrap_err(), Error::BadBlob);
}

#[test]
fn misuse_is_refused() {
    let ek = export_key();
    let k = pkcs8();
    assert_eq!(wrap(&k, PW, &ek, "").unwrap_err(), Error::EmptyAccount);
    assert_eq!(wrap(&k, b"", &ek, "a").unwrap_err(), Error::EmptyPassword);
    assert_eq!(wrap(&k, PW, &ek[..63], "a").unwrap_err(), Error::BadExportKey);
    assert_eq!(wrap(&k, PW, &[0u8; 65], "a").unwrap_err(), Error::BadExportKey);
    assert_eq!(wrap(&[], PW, &ek, "a").unwrap_err(), Error::EmptyKey);
    assert_eq!(wrap(&vec![1u8; 16 * 1024 + 1], PW, &ek, "a").unwrap_err(), Error::KeyTooLarge);
    assert_eq!(unwrap(W2, b"", &ek, "alice-id").unwrap_err(), Error::EmptyPassword);
    let weak = Params { m: FLOOR.m - 1, ..FLOOR };
    assert_eq!(wrap_with(&k, PW, &ek, "a", weak, salt(), nonce()).unwrap_err(), Error::ParamsBelowMinimum);
    // All-zero salt or nonce (an injection bug) is refused.
    assert_eq!(wrap_with(&k, PW, &ek, "a", FLOOR, [0; 16], nonce()).unwrap_err(), Error::RngFailed);
    assert_eq!(wrap_with(&k, PW, &ek, "a", FLOOR, salt(), [0; 12]).unwrap_err(), Error::RngFailed);
}

#[test]
fn error_codes_are_stable() {
    let codes = [
        (Error::EmptyAccount, "EMPTY_ACCOUNT"),
        (Error::EmptyPassword, "EMPTY_PASSWORD"),
        (Error::EmptyKey, "EMPTY_KEY"),
        (Error::KeyTooLarge, "KEY_TOO_LARGE"),
        (Error::BadExportKey, "BAD_EXPORT_KEY"),
        (Error::BadBlob, "BAD_BLOB"),
        (Error::ParamsBelowMinimum, "PARAMS_BELOW_MINIMUM"),
        (Error::ParamsAboveMaximum, "PARAMS_ABOVE_MAXIMUM"),
        (Error::DecryptFailed, "DECRYPT_FAILED"),
        (Error::RngFailed, "RNG_FAILED"),
        (Error::InputTooLarge, "INPUT_TOO_LARGE"),
        (Error::Internal, "INTERNAL"),
    ];
    for (e, c) in codes {
        assert_eq!(e.code(), c);
    }
}

#[test]
fn parser_fuzz_never_panics() {
    use base64::Engine as _;
    // Deterministic pseudo-random blobs: random bytes (mostly rejected by the header checks, so cheap), and valid-looking
    // headers at the floor with random bodies (a few reach decryption). Nothing may panic.
    let ek = export_key();
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as usize
    };
    for round in 0..3000 {
        let len = next() % 120;
        let mut raw: Vec<u8> = (0..len).map(|_| u8::try_from(next() % 256).unwrap()).collect();
        if round % 100 == 0 && raw.len() >= 58 {
            raw[0] = 1;
            raw[1..5].copy_from_slice(&FLOOR.m.to_be_bytes());
            raw[5..9].copy_from_slice(&FLOOR.t.to_be_bytes());
            raw[9..13].copy_from_slice(&1u32.to_be_bytes());
        }
        let blob = if round % 7 == 0 {
            String::from_utf8_lossy(&raw).into_owned()
        } else {
            format!("hw1:{}", base64::engine::general_purpose::STANDARD.encode(&raw))
        };
        let _ = unwrap(&blob, PW, &ek, "alice-id");
        let _ = needs_rewrap(&blob);
    }
}
