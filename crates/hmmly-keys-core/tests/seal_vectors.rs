//! Sealed box known-answer vectors (docs/design-seal.md section 6), tamper, invalid-curve, size and misuse tests.
//! Run with `cargo test -p hmmly-keys-core --features deterministic`.
#![cfg(feature = "deterministic")]
use hmmly_keys_core::seal::{
    Error, MAX_CONTEXT, MAX_PLAINTEXT, derive_sealing_keypair, derive_sealing_keypair_skipping, generate_keypair, open,
    seal, seal_with_ephemeral,
};
use p256::SecretKey;
use p256::pkcs8::DecodePrivateKey;

const PKCS8: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20a14403420004515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354";
const PUBLIC: &str = "04515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354";
const EPHEMERAL: &str = "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40";
const S1: &str = "01041f140146bfb1b251f84f4ddbe0d4cdcfd77afd984a9520e35794021f8312bb9eec995a08b1fa7704df3dcc0b50a9665263fb7711f95f9f8a449c5096e47c892b9ed4a16e1f0a1c4818aead02e453baaa1f2ef51d8fa09231b6636817c52374b0";
const S2: &str = "01041f140146bfb1b251f84f4ddbe0d4cdcfd77afd984a9520e35794021f8312bb9eec995a08b1fa7704df3dcc0b50a9665263fb7711f95f9f8a449c5096e47c892b613f3dc5d6a8b188394645eee214ee01";
const S3: &str = "01041f140146bfb1b251f84f4ddbe0d4cdcfd77afd984a9520e35794021f8312bb9eec995a08b1fa7704df3dcc0b50a9665263fb7711f95f9f8a449c5096e47c892b12ec040e98482631a355b4e3e8a21bd26b6fd889c54fc3460ab6ce2fa45f68dc50a8e14fc6177805739c0574338f5b182eeec4a3459e494ac114b53eb6941a4c7937399ed495640d0f66467ff1f5d2bf2a011c94353f6553a92c8c875f9002d6ede10fa2a24a023bd5c9369079cb8a5e27d3742d8cf9724c6bc6d4bdb38fe338b0f95980eca661c4037d0014e9687108b623a159228d60afb267992b8bebf560182816dff82b36c25bdc879e2e5be4d97f035dc08398d36214428a46666dd70b5ef7c3cdbe38f112f9c511a1ad60ff9b4a98f0f2889da364fe13fa2e05e23c2f152eee742ea1c0d5a8aa353e889a281897075e59486c749a8d8575a9f329b68139198c82a273c7873c9d239c7cbce7b493f4ce576b375599ca4f754846a6275e26918d77a531fe247cebde2d1ec60056741ddf6a7b6ff3f6409b01d9ca8d62ecb639b987a112dd15a02bec2d9e4d068764ef669443d2714aa05377340b3636043dc120968c5d020d3512134c0ebe535e34128ea244034b2a9e75a3cccee993b0f2a383456a1d88b24469453dc94915e17b678e248395dc0eb0c3c0e3ff192e3f21029a22c8d367908ff751498c672adf3d6fb03474574e2ceb34be250e1a42c825a62f3bffeef3d7cb8d41a76d090f9734c986e72f46046d41aa15c89471e520a879f90dc681eb5f947a2ba582d5c3d7c4439de746b25b0aa82ea3b9a171121ca8c0ef5d22c48eb965c73ab6e149a40b87dc1e24e2001d81aee777171f5c9dcd0061e85ccdd92df1af3c0bcf294d16c4889ee2833322a376e21b1f6e3c71e11a2a5cf99effe6b48b84c8a9ba124a25d0696be2db937f1021b9c632c46fc327ddfdcbdcde461c05172e2cb72858d85321506b2526a9830cbcd8bffb256160c433389e4299313178a5dfdad8a984fe442f240e0a076fa66357afe65e9d47660a59bda619065370fddff4f709e8a5466882ed4651cf2d0c16eaa3189be3d4d7f769ec6dda207b7b41e12c7ac6397834caef7d502472eaf129badc33c966566ed6469e54dd51016c8aca40a724752c1cea1e8b25fcf8ef1ebc38ed6fa406d9ef7fdbbe1ed87b4ee665ed875eba76d8c86406ff6b680a56fe139cf595d43668af75edd4d0c04d6c1b8e68f24f258823a2f3fea39de2522ce440f2b99820648973204aca5430159c3cb011b3aec8a82307dc3eddd410bc39cac08e1373e634af709dc014325cb8fdfd7bf262cc8b4dd73134587a10405cdb1924491511303f912646aa3f779217059bab56316bcc488cfd0779d92b255369e8902af89520458a975c639b3e648afc990565b997315f3f869c08a866a4c62bde786343282ec64cba69ec2337b5f6024e503b77ea01ea63407ab2ae3e6aead9c9de85cebabe701e94f6fd5dcca8200c9b2e48a16fa4a61d3439da31aa9d11883a96c1";
const C1: &[u8] = b"bbn/headshot/v1/alice-id";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn to_hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |a, x| a + &format!("{x:02x}"))
}
fn eph() -> [u8; 32] {
    hex(EPHEMERAL).try_into().unwrap()
}
fn s3_plaintext() -> Vec<u8> {
    (0..1000).map(|i| u8::try_from(i % 251).unwrap()).collect()
}
fn s3_context() -> Vec<u8> {
    [b"bbn/verify/frames/v1/".as_slice(), &[b'x'; 40]].concat()
}

#[test]
fn known_answer_vectors() {
    let (pk, sk) = (hex(PUBLIC), hex(PKCS8));
    for (sealed, plaintext, context) in [
        (S1, b"hello sealed box".to_vec(), C1.to_vec()),
        (S2, Vec::new(), b"c".to_vec()),
        (S3, s3_plaintext(), s3_context()),
    ] {
        assert_eq!(to_hex(&seal_with_ephemeral(&pk, &plaintext, &context, &eph()).unwrap()), sealed);
        assert_eq!(open(&sk, &hex(sealed), &context).unwrap().as_slice(), plaintext.as_slice());
    }
}

#[test]
fn random_roundtrip_sizes_and_freshness() {
    let (sk, pk) = generate_keypair().unwrap();
    for len in [0usize, 1, 2, 1000, MAX_PLAINTEXT] {
        let plaintext: Vec<u8> = (0..len).map(|i| u8::try_from(i % 253).unwrap()).collect();
        let sealed = seal(&pk, &plaintext, C1).unwrap();
        assert_eq!(sealed.len(), 1 + 65 + len + 16, "layout length for {len}");
        assert_eq!(sealed[0], 1);
        assert_eq!(sealed[1], 4);
        assert_eq!(open(&sk, &sealed, C1).unwrap().as_slice(), plaintext.as_slice());
    }
    let a = seal(&pk, b"same", C1).unwrap();
    let b = seal(&pk, b"same", C1).unwrap();
    assert_ne!(a, b, "a fresh ephemeral key every time");
    assert_ne!(a[1..66], b[1..66]);
}

#[test]
fn every_byte_is_authenticated() {
    let (sk, pk) = (hex(PKCS8), hex(PUBLIC));
    let sealed = seal_with_ephemeral(&pk, b"hello sealed box", C1, &eph()).unwrap();
    assert_eq!(open(&sk, &sealed, C1).unwrap().as_slice(), b"hello sealed box");
    for i in 0..sealed.len() {
        for bit in [0x01u8, 0x80] {
            let mut t = sealed.clone();
            t[i] ^= bit;
            let e = open(&sk, &t, C1).unwrap_err();
            assert!(matches!(e, Error::BadSealed | Error::DecryptFailed), "byte {i} bit {bit}: {e:?}");
            if i == 0 {
                assert_eq!(e, Error::BadSealed, "a wrong version is refused");
            }
        }
    }
}

#[test]
fn wrong_context_wrong_recipient_and_truncation() {
    let (sk, pk) = (hex(PKCS8), hex(PUBLIC));
    let sealed = seal(&pk, b"secret", C1).unwrap();
    assert_eq!(open(&sk, &sealed, b"bbn/headshot/v1/bob-id").unwrap_err(), Error::DecryptFailed);
    assert_eq!(open(&sk, &sealed, b"bbn/headshot/v1/alice-i").unwrap_err(), Error::DecryptFailed);
    let (other_sk, _) = generate_keypair().unwrap();
    assert_eq!(open(&other_sk, &sealed, C1).unwrap_err(), Error::DecryptFailed);
    // Truncated or extended input never opens.
    for len in 0..sealed.len() {
        assert!(open(&sk, &sealed[..len], C1).is_err(), "truncated to {len}");
    }
    let mut longer = sealed.clone();
    longer.push(0);
    assert_eq!(open(&sk, &longer, C1).unwrap_err(), Error::DecryptFailed);
    assert_eq!(open(&sk, &[], C1).unwrap_err(), Error::BadSealed);
}

#[test]
fn invalid_public_keys_are_refused() {
    let good = hex(PUBLIC);
    let mut off_curve = good.clone();
    off_curve[64] ^= 1; // y changed: not on the curve
    let mut compressed = vec![0x02];
    compressed.extend_from_slice(&good[1..33]);
    let mut x_too_big = vec![0x04];
    x_too_big.extend_from_slice(&[0xff; 64]); // coordinates >= p
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x00],                         // the identity in SEC1
        vec![0x04; 65],                     // not on the curve
        [0x04, 0, 0, 0, 0].repeat(13),      // not on the curve
        [vec![0x04], vec![0; 64]].concat(), // (0, 0)
        off_curve,
        compressed, // valid point, but only uncompressed is accepted
        x_too_big,
        good[..64].to_vec(),
        [good.clone(), vec![0]].concat(),
        [vec![0x05], good[1..].to_vec()].concat(), // wrong prefix byte
        [vec![0x06], good[1..].to_vec()].concat(), // hybrid prefix
    ];
    for pk in &cases {
        assert_eq!(seal(pk, b"x", C1).unwrap_err(), Error::BadPublicKey, "{}", to_hex(pk));
    }
    // An invalid ephemeral point inside sealed data is BAD_SEALED, before any key agreement.
    let sk = hex(PKCS8);
    for bad in [vec![0x04; 65], [vec![0x04], vec![0; 64]].concat(), vec![0x02; 65]] {
        let mut sealed = vec![1u8];
        sealed.extend_from_slice(&bad);
        sealed.extend_from_slice(&[0u8; 16]);
        assert_eq!(open(&sk, &sealed, C1).unwrap_err(), Error::BadSealed);
    }
}

#[test]
fn invalid_private_keys_are_refused() {
    let sealed = hex(S1);
    for sk in [Vec::new(), vec![0u8; 32], hex(PKCS8)[1..].to_vec(), hex(PKCS8)[..50].to_vec(), vec![0x30, 0x00]] {
        assert_eq!(open(&sk, &sealed, C1).unwrap_err(), Error::BadPrivateKey);
    }
}

#[test]
fn misuse_is_refused() {
    let (sk, pk) = (hex(PKCS8), hex(PUBLIC));
    assert_eq!(seal(&pk, b"x", b"").unwrap_err(), Error::EmptyContext);
    assert_eq!(open(&sk, &hex(S1), b"").unwrap_err(), Error::EmptyContext);
    assert_eq!(seal(&pk, b"x", &vec![b'c'; MAX_CONTEXT + 1]).unwrap_err(), Error::TooLarge);
    assert_eq!(seal(&pk, b"x", &vec![b'c'; MAX_CONTEXT]).map(|_| ()), Ok(()));
    assert_eq!(seal(&pk, &vec![0u8; MAX_PLAINTEXT + 1], C1).unwrap_err(), Error::TooLarge);
    assert_eq!(seal_with_ephemeral(&pk, b"x", C1, &[0u8; 32]).unwrap_err(), Error::RngFailed);
    // Sealed data that is too long to be valid is refused up front, even with a valid ephemeral key.
    let mut huge = hex(S1);
    huge.resize(1 + 65 + MAX_PLAINTEXT + 16 + 1, 7);
    assert_eq!(open(&sk, &huge, C1).unwrap_err(), Error::BadSealed);
    huge.truncate(1 + 65 + MAX_PLAINTEXT + 16);
    assert_eq!(open(&sk, &huge, C1).unwrap_err(), Error::DecryptFailed, "the maximum length is still processed");
}

#[test]
fn error_codes_are_stable() {
    for (e, c) in [
        (Error::BadPublicKey, "BAD_PUBLIC_KEY"),
        (Error::BadPrivateKey, "BAD_PRIVATE_KEY"),
        (Error::BadSealed, "BAD_SEALED"),
        (Error::DecryptFailed, "DECRYPT_FAILED"),
        (Error::TooLarge, "TOO_LARGE"),
        (Error::EmptyContext, "EMPTY_CONTEXT"),
        (Error::EmptyLabel, "EMPTY_LABEL"),
        (Error::RngFailed, "RNG_FAILED"),
        (Error::Internal, "INTERNAL"),
    ] {
        assert_eq!(e.code(), c);
    }
}

#[test]
fn parser_fuzz_never_panics() {
    let sk = hex(PKCS8);
    let mut state = 0x1234_5678_9abc_def1_u64;
    let mut next = move || {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(state >> 40).unwrap()
    };
    for round in 0..3000 {
        let len = next() % 200;
        let mut raw: Vec<u8> = (0..len).map(|_| u8::try_from(next() % 256).unwrap()).collect();
        if round % 3 == 0 && !raw.is_empty() {
            raw[0] = 1;
        }
        if round % 5 == 0 && raw.len() > 1 {
            raw[1] = 4;
        }
        let _ = open(&sk, &raw, C1);
        let _ = open(&raw, &hex(S1), C1);
        let _ = seal(&raw, b"x", C1);
    }
}

const D1: (&str, &str) = (
    "5cb0797556e1139ed1d471e1cb4eff4e692ffe708c35092c1f579d78c98f0cd3",
    "04b94aae56c383e819caf53d1d6c1f04e156ba91a165c3f6c8e30efecb5ec01d46eefce1aa0969acd1a1b1547258d6937cb928e91df140b98b645bcaa41bba5e86",
);
const D2: (&str, &str) = (
    "a4d0e3d7c7a704f64dd406277380112399caa93f1927038d20a5deb362dbff57",
    "04c2d81cadc078346c094f5f48ee47d9106577524da6ec995ef4ed13156c2c856b86bf870a0fefcf95dbcb74a635e384da9f7f6cea005c14c3a8a13525852992cc",
);
const D3: (&str, &str) = (
    "44811ea400ca1849d602d0c54462c86325ff415dffb10cfc9332472e2e7b72da",
    "04da77ceecf97d064c1084ed1b9bfc5321cae78b73ffc2062f7260a0a77eb3edd04f576db18f06112fadb1352c0ff1bfe35141d21cea60e03716e4fdd45cb331ce",
);

fn scalar_of(pkcs8: &[u8]) -> String {
    to_hex(SecretKey::from_pkcs8_der(pkcs8).unwrap().to_bytes().as_slice())
}

#[test]
fn derived_sealing_key_vectors() {
    let account = hex(PKCS8);
    for (label, skip, want) in [(&b"headshot/v1"[..], 0u8, D1), (b"other/v1", 0, D2), (b"headshot/v1", 1, D3)] {
        let (sk, pk) = if skip == 0 {
            derive_sealing_keypair(&account, label).unwrap()
        } else {
            derive_sealing_keypair_skipping(&account, label, skip).unwrap()
        };
        assert_eq!(scalar_of(&sk), want.0, "scalar");
        assert_eq!(to_hex(&pk), want.1, "public key");
    }
    // The retry path really changes the result, and skipping nothing equals the plain function.
    assert_ne!(D1.0, D3.0);
    let plain = derive_sealing_keypair(&account, b"headshot/v1").unwrap();
    let zero = derive_sealing_keypair_skipping(&account, b"headshot/v1", 0).unwrap();
    assert_eq!(plain.1, zero.1);
}

#[test]
fn derived_sealing_key_properties() {
    let account = hex(PKCS8);
    let (sk1, pk1) = derive_sealing_keypair(&account, b"headshot/v1").unwrap();
    let (sk1b, pk1b) = derive_sealing_keypair(&account, b"headshot/v1").unwrap();
    assert_eq!((sk1.as_slice(), pk1), (sk1b.as_slice(), pk1b), "deterministic");
    let (_, pk2) = derive_sealing_keypair(&account, b"other/v1").unwrap();
    assert_ne!(pk1, pk2, "different labels give different keys");
    assert_ne!(to_hex(&pk1), PUBLIC, "never equal to the account key");
    assert_ne!(scalar_of(&sk1), to_hex(&hex(PKCS8)[36..68]), "scalar differs from the account scalar");
    // Another account key gives another derived key.
    let (other_account, _) = generate_keypair().unwrap();
    assert_ne!(derive_sealing_keypair(&other_account, b"headshot/v1").unwrap().1, pk1);
    // Seal/open round trip with the derived pair; the account key cannot open what was sealed to the derived key.
    let sealed = seal(&pk1, b"headshot", C1).unwrap();
    assert_eq!(open(&sk1, &sealed, C1).unwrap().as_slice(), b"headshot");
    assert_eq!(open(&account, &sealed, C1).unwrap_err(), Error::DecryptFailed);
    assert_eq!(open(&sk1, &seal(&hex(PUBLIC), b"x", C1).unwrap(), C1).unwrap_err(), Error::DecryptFailed);
}

#[test]
fn derive_rejects_bad_input() {
    let account = hex(PKCS8);
    assert_eq!(derive_sealing_keypair(&account, b"").unwrap_err(), Error::EmptyLabel);
    assert_eq!(derive_sealing_keypair(&account, &vec![b'l'; MAX_CONTEXT + 1]).unwrap_err(), Error::TooLarge);
    assert!(derive_sealing_keypair(&account, &vec![b'l'; MAX_CONTEXT]).is_ok());
    for bad in [Vec::new(), vec![0u8; 32], account[1..].to_vec(), account[..40].to_vec()] {
        assert_eq!(derive_sealing_keypair(&bad, b"l").unwrap_err(), Error::BadPrivateKey);
    }
}
