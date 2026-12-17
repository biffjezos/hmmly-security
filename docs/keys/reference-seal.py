#!/usr/bin/env python3
"""Reference implementation of the hmmly-keys sealed box (docs/design-seal.md): HPKE RFC 9180 base mode,
DHKEM(P-256, HKDF-SHA256) + HKDF-SHA256 + AES-256-GCM, written from the RFC text. Needs `cryptography`.
Run it to print the known-answer vectors. Implement from the spec, then compare."""
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hmac

LABEL = b"hmmly-keys/seal/v1"
SUITE_KEM = b"KEM" + b"\x00\x10"
SUITE = b"HPKE" + b"\x00\x10" + b"\x00\x01" + b"\x00\x02"


def lp(x: bytes) -> bytes:
    return struct.pack(">I", len(x)) + x


def extract(salt: bytes, ikm: bytes) -> bytes:
    h = hmac.HMAC(salt or b"\x00" * 32, hashes.SHA256())
    h.update(ikm)
    return h.finalize()


def labeled_extract(suite, salt, label, ikm):
    return extract(salt, b"HPKE-v1" + suite + label + ikm)


def labeled_expand(suite, prk, label, info, length):
    return expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite + label + info, length)


def expand(prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        h = hmac.HMAC(prk, hashes.SHA256()); h.update(t + info + bytes([i])); t = h.finalize(); out += t; i += 1
    return out[:length]


def point(public) -> bytes:
    return public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def seal(recipient_pub: bytes, plaintext: bytes, context: bytes, ephemeral_secret: bytes) -> bytes:
    pk_r = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), recipient_pub)
    sk_e = ec.derive_private_key(int.from_bytes(ephemeral_secret, "big"), ec.SECP256R1())
    enc = point(sk_e.public_key())
    dh = sk_e.exchange(ec.ECDH(), pk_r)
    eae_prk = labeled_extract(SUITE_KEM, b"", b"eae_prk", dh)
    shared = labeled_expand(SUITE_KEM, eae_prk, b"shared_secret", enc + recipient_pub, 32)
    info = lp(LABEL) + lp(context)
    psk_id_hash = labeled_extract(SUITE, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(SUITE, b"", b"info_hash", info)
    ks_context = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(SUITE, shared, b"secret", b"")
    key = labeled_expand(SUITE, secret, b"key", ks_context, 32)
    nonce = labeled_expand(SUITE, secret, b"base_nonce", ks_context, 12)
    return b"\x01" + enc + AESGCM(key).encrypt(nonce, plaintext, b"")


SEAL_KEY_LABEL = b"hmmly-keys/seal-key/v1"
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def derive_sealing(account_scalar: bytes, label: bytes, skip: int = 0):
    """Deterministic sealing key: HKDF-SHA256 (empty salt) of the account scalar, info = lp(label) || lp(seal-key label)
    || counter byte, 32 bytes; the first valid nonzero scalar below n wins (`skip` forces earlier valid ones to be refused)."""
    prk = extract(b"", account_scalar)
    base = lp(SEAL_KEY_LABEL) + lp(label)
    for counter in range(256):
        candidate = int.from_bytes(expand(prk, base + bytes([counter]), 32), "big")
        if not 0 < candidate < P256_N:
            continue
        if skip > 0:
            skip -= 1
            continue
        key = ec.derive_private_key(candidate, ec.SECP256R1())
        return candidate.to_bytes(32, "big"), point(key.public_key())
    raise ValueError("no valid candidate")


if __name__ == "__main__":
    sk_r_bytes = bytes(range(1, 33))
    sk_r = ec.derive_private_key(int.from_bytes(sk_r_bytes, "big"), ec.SECP256R1())
    pk_r = point(sk_r.public_key())
    pkcs8 = sk_r.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    sk_e = bytes(range(33, 65))
    print("recipient private (raw scalar) =", sk_r_bytes.hex())
    print("recipient private (PKCS#8)     =", pkcs8.hex())
    print("recipient public (65 bytes)    =", pk_r.hex())
    print("ephemeral secret               =", sk_e.hex())
    print("S1 context 'bbn/headshot/v1/alice-id', plaintext 'hello sealed box' =", seal(pk_r, b"hello sealed box", b"bbn/headshot/v1/alice-id", sk_e).hex())
    print("S2 context 'c', plaintext empty                                      =", seal(pk_r, b"", b"c", sk_e).hex())
    print("S3 context 'bbn/verify/frames/v1/' + 'x'*40, plaintext bytes(i % 251 for i in range(1000)) =", seal(pk_r, bytes(i % 251 for i in range(1000)), b"bbn/verify/frames/v1/" + b"x" * 40, sk_e).hex())
    for name, label, skip in [("D1", b"headshot/v1", 0), ("D2", b"other/v1", 0), ("D3 (first valid candidate forced invalid)", b"headshot/v1", 1)]:
        scalar, public = derive_sealing(sk_r_bytes, label, skip)
        print(f"{name} label {label.decode()!r}: scalar =", scalar.hex(), "public =", public.hex())
