#!/usr/bin/env python3
"""Second implementation of B1 (section 3-5 of design-b1.md), written from the text by the hmmly-auth agent without
reading reference-b1.py. Kept as an independent cross-check; with the S1 and S2 clarifications applied."""
import base64, struct
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

LABEL = b"hmmly-keys/wrap/v1"; PURPOSE = b"pkcs8"
FLOOR = dict(m=32768, t=2, p=1); CEILING = dict(m=262144, t=6, p=1)


def lp(x): return struct.pack(">I", len(x)) + x


def derive(password, export_key, account, salt, m, t, p):
    argon = hash_secret_raw(secret=password, salt=salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID, version=0x13)
    ikm = lp(argon) + lp(export_key); info = lp(LABEL) + lp(account.encode())
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm), argon


def header(m, t, p, salt): return bytes([1]) + struct.pack(">III", m, t, p) + salt  # 29 bytes


def aad(account, hdr): return lp(LABEL) + lp(PURPOSE) + lp(account.encode()) + hdr


def wrap(private_key, password, export_key, account, salt, nonce, m, t, p):
    hdr = header(m, t, p, salt); key, _ = derive(password, export_key, account, salt, m, t, p)
    return "hw1:" + base64.b64encode(hdr + nonce + AESGCM(key).encrypt(nonce, private_key, aad(account, hdr))).decode()


class Err(Exception): pass


def parse(blob):
    if len(blob) > 21928 or not blob.startswith("hw1:"): raise Err("BAD_BLOB")
    try: raw = base64.b64decode(blob[4:], validate=True)
    except Exception: raise Err("BAD_BLOB")
    if base64.b64encode(raw).decode() != blob[4:] or not 58 <= len(raw) <= 16441 or raw[0] != 1: raise Err("BAD_BLOB")
    m, t, p = struct.unpack(">III", raw[1:13])
    if m < FLOOR["m"] or t < FLOOR["t"] or p < FLOOR["p"]: raise Err("PARAMS_BELOW_MINIMUM")
    if m > CEILING["m"] or t > CEILING["t"] or p > CEILING["p"]: raise Err("PARAMS_ABOVE_MAXIMUM")
    return raw[:29], raw[13:29], raw[29:41], raw[41:], (m, t, p)


def unwrap(blob, password, export_key, account):
    hdr, salt, nonce, ct, (m, t, p) = parse(blob); key, _ = derive(password, export_key, account, salt, m, t, p)
    try: return AESGCM(key).decrypt(nonce, ct, aad(account, hdr))
    except InvalidTag: raise Err("DECRYPT_FAILED")
