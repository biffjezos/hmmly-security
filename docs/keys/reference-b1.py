#!/usr/bin/env python3
"""Reference implementation of hmmly-keys part B1 (password-wrapped private key, format hw1).

Needs `argon2-cffi` and `cryptography`. It exists to produce the known-answer vectors in design-b1.md and to let
anyone cross-check an implementation from the spec: implement from the text, then compare. Run it to print vectors.
"""
import base64
import struct

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

LABEL = b"hmmly-keys/wrap/v1"
PURPOSE = b"pkcs8"
PREFIX = "hw1:"
FLOOR, CEILING = (32768, 2, 1), (262144, 6, 1)


def lp(x: bytes) -> bytes:
    return struct.pack(">I", len(x)) + x


def wrap(private_key, password, export_key, account, params, salt, nonce) -> str:
    m, t, p = params
    assert FLOOR <= params <= CEILING and len(export_key) == 64 and len(salt) == 16 and len(nonce) == 12
    header = b"\x01" + struct.pack(">III", m, t, p) + salt
    argon = hash_secret_raw(password, salt, t, m, p, 32, Type.ID, 0x13)
    key = HKDF(hashes.SHA256(), 32, salt, lp(LABEL) + lp(account.encode())).derive(lp(argon) + lp(export_key))
    aad = lp(LABEL) + lp(PURPOSE) + lp(account.encode()) + header
    return PREFIX + base64.b64encode(header + nonce + AESGCM(key).encrypt(nonce, private_key, aad)).decode()


if __name__ == "__main__":
    pkcs8 = bytes(range(1, 139))                    # stand-in for a 138-byte PKCS#8 P-256 key
    export_key = bytes(range(64))
    salt, nonce = bytes(range(16, 32)), bytes(range(32, 44))
    pw, acct = "correct horse battery staple".encode(), "alice-id"
    for name, params, args in [
        ("W1 64 MiB, t=3 (previous current)", (65536, 3, 1), (pkcs8, pw, export_key, acct)),
        ("W2 floor params", (32768, 2, 1), (pkcs8, pw, export_key, acct)),
        ("W3 other account", (32768, 2, 1), (pkcs8, pw, export_key, "bob-id")),
        ("W4 other password", (32768, 2, 1), (pkcs8, b"another password", export_key, acct)),
        ("W5 other export key", (32768, 2, 1), (pkcs8, pw, bytes(range(1, 65)), acct)),
        ("W7 current params 128 MiB, t=3", (131072, 3, 1), (pkcs8, pw, export_key, acct)),
        ("W6 unicode password and account", (32768, 2, 1), (pkcs8, "pässwörd-日本".encode(), export_key, "zoë-ü")),
    ]:
        print(name, wrap(*args, params, salt, nonce))
