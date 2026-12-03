// Runs the compiled browser client under Node. Usage: node smoke.cjs <dir with the nodejs-target build>
// Mirrors the B2 vectors (docs/design-b2.md section 6) through the real WASM exports.
const assert = require('node:assert/strict');
const path = require('node:path');
const wasm = require(path.resolve(process.argv[2], 'hmmly_keys_wasm.js'));

const range = (a, b) => Uint8Array.from({ length: b - a + 1 }, (_, i) => a + i);
const throwsCode = (fn, code) => assert.throws(fn, (e) => e === code || (e && e.message === code) || String(e) === code, `expected ${code}`);

for (const name of ['fingerprint', 'observe_key', 'accept_key_change', 'mark_key_verified']) {
  assert.equal(typeof wasm[name], 'function', `missing export ${name}`);
}

const keyA = range(0, 64);
const keyB = range(100, 164);
const keyBFlipped = Uint8Array.from(keyB); keyBFlipped[0] ^= 1;
const unicodeKey = Uint8Array.from([4, ...range(1, 64)]);
const enc = new TextEncoder();

// Fingerprints F1-F6.
assert.equal(wasm.fingerprint('alice-id', keyA, 'bob-id', keyB), '6464 9787 4274 8374 5348 2607 9570 2961');
assert.equal(wasm.fingerprint('bob-id', keyB, 'alice-id', keyA), '6464 9787 4274 8374 5348 2607 9570 2961');
assert.equal(wasm.fingerprint('alice-id', keyA, 'bob-id', keyBFlipped), '1747 6144 8974 2890 0402 7323 8919 4618');
assert.equal(wasm.fingerprint('alice-id', keyA, 'ab', enc.encode('c')), '5214 4607 0049 1442 1633 2436 8984 7791');
assert.equal(wasm.fingerprint('alice-id', keyA, 'a', enc.encode('bc')), '0870 9888 9047 0369 7612 7149 1574 0786');
assert.equal(wasm.fingerprint('zoë-ü', unicodeKey, 'bob-id', keyB), '1592 0419 4607 9897 1536 3110 7588 1360');
throwsCode(() => wasm.fingerprint('', keyA, 'bob-id', keyB), 'EMPTY_ACCOUNT');
throwsCode(() => wasm.fingerprint('alice-id', keyA, 'bob-id', new Uint8Array()), 'EMPTY_KEY');

// Pins P1, P2, P3, A1 and the state machine.
const P1 = 'hk1:44ec37c2b2c8eaa526fd6235f2d753c66daed8e44c83fc98b81b0c22667cb44d:u';
const P2 = 'hk1:44ec37c2b2c8eaa526fd6235f2d753c66daed8e44c83fc98b81b0c22667cb44d:v';
assert.deepEqual({ ...wasm.observe_key(null, 'alice-id', 'bob-id', keyB) }, { outcome: 'first', verified: false, pin: P1 });
assert.deepEqual({ ...wasm.observe_key(P1, 'alice-id', 'bob-id', keyB) }, { outcome: 'same', verified: false, pin: null });
assert.deepEqual({ ...wasm.observe_key(P2, 'alice-id', 'bob-id', keyB) }, { outcome: 'same', verified: true, pin: null });
assert.deepEqual({ ...wasm.observe_key(P2, 'alice-id', 'bob-id', keyBFlipped) }, { outcome: 'changed', verified: true, pin: null });
assert.equal(wasm.observe_key(P1, 'carol-id', 'bob-id', keyB).outcome, 'changed');
assert.equal(wasm.mark_key_verified(P1, 'alice-id', 'bob-id', keyB), P2);
assert.equal(wasm.accept_key_change('carol-id', 'bob-id', keyB), 'hk1:896b92f551892b1d148bd1f1b7d334951d980f161d4960265c180a37f5611e5f:u');
assert.equal(wasm.accept_key_change('alice-id', 'bob-id', keyBFlipped), 'hk1:3e7dd3a40c396fa0fcba84cc3be99a0a28685c4b5a5d00aa0943cb91335f754e:u');
throwsCode(() => wasm.mark_key_verified(P1, 'alice-id', 'bob-id', keyBFlipped), 'KEY_MISMATCH');
throwsCode(() => wasm.mark_key_verified('garbage', 'alice-id', 'bob-id', keyB), 'BAD_PIN');
throwsCode(() => wasm.observe_key('hk1:zz:u', 'alice-id', 'bob-id', keyB), 'BAD_PIN');
throwsCode(() => wasm.observe_key(null, 'alice-id', 'bob-id', new Uint8Array()), 'EMPTY_KEY');

// ---- B1: password-wrapped private key (docs/design-b1.md) ----
// The wasm calls overwrite their secret inputs, so the helpers hand them copies.
const unwrapKey = (blob, p, e, a) => wasm.unwrap_private_key(blob, p.slice(), e.slice(), a);
const wrapKey = (k, p, e, a) => wasm.wrap_private_key(k.slice(), p.slice(), e.slice(), a);
const pkcs8 = range(1, 138);
const exportKey = range(0, 63);
const pw = enc.encode('correct horse battery staple');
const W2 = 'hw1:AQAAgAAAAAACAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKisVR3ZKFp8cmwVVlbm2xLN6xpCAzDH96fK5biwpXJ3Pw2bwPwAY3HgmVfzLo8jFLBdSzEbqx6SrX0GkVPhon4vr78/W5z/g58IfZEOSTZ89mEVvTvnWvp3INR/UVjNwPJUxe1A8PCFYF4q6vIV9lVAm1u8GR8TCDGJcAXPejs5jkd5SsYknV+MVQOGRn123bwUxwMZ9WXjp6ZWD';
const W1 = 'hw1:AQABAAAAAAADAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKitRdDcMLn1kZKdaQZGJynTqGfPNJR0MRN5Q0vucd/GzWvUYDXtBhRuJDejjst3fWk2I4pCx8VAHhi186vW7KQchWnCYOiPc5//wpNbHjGNy3EU1ySPviTRc6cPuwXoK6nD2qbxfYC7XtXMVFIhroec/XaD9SK0fBqXNqrbVpgYM6cw14HdhzcPZKDx7d8Dm9G61LHrYHHhBuJzW';
const W7 = 'hw1:AQACAAAAAAADAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKitnrSnPhVy6X2LZnsHc5CPVWrnIMqI+4EhdLcFOiZvktO64xpNz/IEUqkTa/iFQs1zyuKb+4s1ovhmoZdqVpnZZg8r1BesyKjB+sumXWr5NTr9dnS/XM2BJqtBkfgzwdctuX3GxRowfrZ/S4A6JPX4RxPuD28TcwpEkSEBa+MKTsPN0KD0FDUx8Lmg2eGWOGbeDnQqz8IZWKGmW';
const W6 = 'hw1:AQAAgAAAAAACAAAAARAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKisBmxMhsLSi3joLIdto+FbKxNf2s+C5eRb+fmAgmQ6mEaQylTgMPmWeMobqNSDnG4pYmc5V63UAEQxpPHfFpQe5vmZJNPr9+9CRiDtA/4kG2lSAQneTTyf2F42M+RzmcAZU95z4HnlypxTlUSyuFVfwZa2Y6grsfpjlw1tBb8uVirn0yy2fF3X1ris+gM1Uy4FVJYOjVc+NUtLz';

for (const name of ['wrap_private_key', 'unwrap_private_key', 'blob_needs_rewrap']) {
  assert.equal(typeof wasm[name], 'function', `missing export ${name}`);
}
// Known-answer blobs made by the Python reference open through the real WASM.
assert.deepEqual(unwrapKey(W2, pw, exportKey, 'alice-id'), pkcs8);
assert.deepEqual(unwrapKey(W6, enc.encode('pässwörd-日本'), exportKey, 'zoë-ü'), pkcs8);
assert.equal(wasm.blob_needs_rewrap(W2), true);
assert.equal(wasm.blob_needs_rewrap(W1), true); // 64 MiB, t=3: below the current 128 MiB
assert.equal(wasm.blob_needs_rewrap(W7), false);
assert.deepEqual(unwrapKey(W7, pw, exportKey, 'alice-id'), pkcs8);
throwsCode(() => unwrapKey(W2, pw, exportKey, 'bob-id'), 'DECRYPT_FAILED');
throwsCode(() => unwrapKey(W2, enc.encode('wrong'), exportKey, 'alice-id'), 'DECRYPT_FAILED');
throwsCode(() => unwrapKey('hw1:AAAA', pw, exportKey, 'alice-id'), 'BAD_BLOB');
throwsCode(() => unwrapKey('nonsense', pw, exportKey, 'alice-id'), 'BAD_BLOB');

// Random wrap: round trip, fresh salt/nonce each time, current parameters.
const t0 = Date.now();
const a = wrapKey(pkcs8, pw, exportKey, 'alice-id');
const b = wrapKey(pkcs8, pw, exportKey, 'alice-id');
assert.notEqual(a, b);
assert.deepEqual(unwrapKey(a, pw, exportKey, 'alice-id'), pkcs8);
assert.equal(wasm.blob_needs_rewrap(a), false);
console.log(`wrap x2 + unwrap: ${Date.now() - t0} ms (128 MiB Argon2id, Node)`);
throwsCode(() => wrapKey(pkcs8, pw, exportKey.slice(1), 'alice-id'), 'BAD_EXPORT_KEY');
throwsCode(() => wrapKey(new Uint8Array(), pw, exportKey, 'alice-id'), 'EMPTY_KEY');
throwsCode(() => wrapKey(pkcs8, new Uint8Array(), exportKey, 'alice-id'), 'EMPTY_PASSWORD');
throwsCode(() => wrapKey(pkcs8, pw, exportKey, ''), 'EMPTY_ACCOUNT');

// Secret inputs are overwritten by the call itself (wasm copy and caller's array), on success and on error.
{
  const p = pw.slice(), e = exportKey.slice();
  assert.deepEqual(wasm.unwrap_private_key(W7, p, e, 'alice-id'), pkcs8);
  assert.ok(p.every((x) => x === 0) && e.every((x) => x === 0), 'unwrap must wipe password and export key');
  const p2 = pw.slice(), e2 = exportKey.slice();
  throwsCode(() => wasm.unwrap_private_key(W7, p2, e2, 'bob-id'), 'DECRYPT_FAILED');
  assert.ok(p2.every((x) => x === 0) && e2.every((x) => x === 0), 'unwrap must wipe on error');
  const k = pkcs8.slice(), p3 = pw.slice(), e3 = exportKey.slice();
  wasm.wrap_private_key(k, p3, e3, 'alice-id');
  assert.ok([k, p3, e3].every((x) => x.every((v) => v === 0)), 'wrap must wipe key, password and export key');
  const e4 = exportKey.slice(1);
  throwsCode(() => wasm.wrap_private_key(pkcs8.slice(), pw.slice(), e4, 'alice-id'), 'BAD_EXPORT_KEY');
}

// Independent cross-check of HKDF-SHA256 and AES-256-GCM against the platform's WebCrypto, using the Argon2id
// output of the Python reference for W2 (Node has no Argon2): derive the wrap key and decrypt the blob.
(async () => {
  const argonOut = Buffer.from('589d1c20e71e4a8265786398d4cbcebdc8939a2ef802d5709d6ff9b3283c78e9', 'hex');
  const raw = Buffer.from(W2.slice(4), 'base64');
  const salt = raw.subarray(13, 29), nonce = raw.subarray(29, 41), ct = raw.subarray(41), header = raw.subarray(0, 29);
  const lp = (x) => Buffer.concat([Buffer.from(new Uint8Array(new Uint32Array([x.length]).buffer).reverse()), Buffer.from(x)]);
  const label = Buffer.from('hmmly-keys/wrap/v1');
  const ikm = Buffer.concat([lp(argonOut), lp(exportKey)]);
  const base = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: Buffer.concat([lp(label), lp(Buffer.from('alice-id'))]) },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  const aad = Buffer.concat([lp(label), lp(Buffer.from('pkcs8')), lp(Buffer.from('alice-id')), header]);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, key, ct);
  assert.deepEqual(new Uint8Array(plain), pkcs8);
  console.log('wasm smoke test (B1 WebCrypto cross-check): ok');
})().catch((e) => { console.error(e); process.exit(1); });

// ---- Sealed box (docs/design-seal.md) ----
for (const name of ['generate_sealing_keypair', 'seal_to_key', 'open_sealed']) {
  assert.equal(typeof wasm[name], 'function', `missing export ${name}`);
}
(async () => {
  const subtle = crypto.subtle;
  const cat = (...parts) => Buffer.concat(parts.map((p) => Buffer.from(p)));
  const i2 = (n) => Buffer.from([n >> 8, n & 255]);
  const u32 = (n) => Buffer.from([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
  const hmac = async (key, data) => {
    const k = await subtle.importKey('raw', key.length ? key : new Uint8Array(32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return Buffer.from(await subtle.sign('HMAC', k, data));
  };
  // Independent implementation of RFC 9180 base mode (DHKEM P-256, HKDF-SHA256, AES-256-GCM) on WebCrypto only.
  const suiteKem = cat('KEM', [0, 0x10]);
  const suite = cat('HPKE', [0, 0x10], [0, 1], [0, 2]);
  const lExtract = (st, salt, label, ikm) => hmac(Buffer.from(salt), cat('HPKE-v1', st, label, ikm));
  const lExpand = async (st, prk, label, info, len) => {
    const full = cat(i2(len), 'HPKE-v1', st, label, info);
    let out = Buffer.alloc(0), t = Buffer.alloc(0);
    for (let c = 1; out.length < len; c++) { t = await hmac(prk, cat(t, full, [c])); out = cat(out, t); }
    return out.subarray(0, len);
  };
  const schedule = async (dh, enc, pkR, context) => {
    const shared = await lExpand(suiteKem, await lExtract(suiteKem, Buffer.alloc(0), 'eae_prk', dh), 'shared_secret', cat(enc, pkR), 32);
    const info = cat(u32(18), 'hmmly-keys/seal/v1', u32(context.length), context);
    const ksContext = cat([0], await lExtract(suite, Buffer.alloc(0), 'psk_id_hash', ''), await lExtract(suite, Buffer.alloc(0), 'info_hash', info));
    const secret = await lExtract(suite, shared, 'secret', '');
    return { key: await lExpand(suite, secret, 'key', ksContext, 32), nonce: await lExpand(suite, secret, 'base_nonce', ksContext, 12) };
  };
  const ecdh = (name, pubKey, priv) => subtle.deriveBits({ name: 'ECDH', public: pubKey }, priv, 256);
  const importPub = (raw) => subtle.importKey('raw', raw, { name: 'ECDH', namedCurve: 'P-256' }, true, []);
  const aes = (key, usage) => subtle.importKey('raw', key, 'AES-GCM', false, [usage]);
  const refSeal = async (pkRaw, plaintext, context) => {
    const eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const enc = Buffer.from(await subtle.exportKey('raw', eph.publicKey));
    const dh = Buffer.from(await ecdh('', await importPub(pkRaw), eph.privateKey));
    const { key, nonce } = await schedule(dh, enc, Buffer.from(pkRaw), Buffer.from(context));
    const ct = Buffer.from(await subtle.encrypt({ name: 'AES-GCM', iv: nonce }, await aes(key, 'encrypt'), plaintext));
    return cat([1], enc, ct);
  };
  const refOpen = async (privPkcs8, pkRaw, sealed, context) => {
    const priv = await subtle.importKey('pkcs8', privPkcs8, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const enc = Buffer.from(sealed.subarray(1, 66));
    const dh = Buffer.from(await ecdh('', await importPub(enc), priv));
    const { key, nonce } = await schedule(dh, enc, Buffer.from(pkRaw), Buffer.from(context));
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: nonce }, await aes(key, 'decrypt'), sealed.subarray(66)));
  };

  // Keypair made by WebCrypto: WASM seals and the independent implementation opens; and the other way round.
  const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pubRaw = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
  const privPkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey));
  const ctx = enc.encode('bbn/headshot/v1/alice-id');
  const msg = enc.encode('a headshot, pretend');
  const sealedByWasm = wasm.seal_to_key(pubRaw, msg, ctx);
  assert.equal(sealedByWasm.length, 1 + 65 + msg.length + 16);
  assert.deepEqual(await refOpen(privPkcs8, pubRaw, sealedByWasm, ctx), msg);
  const sealedByRef = await refSeal(pubRaw, msg, ctx);
  assert.deepEqual(wasm.open_sealed(privPkcs8, sealedByRef, ctx), msg);
  for (const len of [0, 1, 100000]) {
    const m = new Uint8Array(len).map((_, i) => i % 249);
    assert.deepEqual(wasm.open_sealed(privPkcs8, await refSeal(pubRaw, m, ctx), ctx), m);
    assert.deepEqual(await refOpen(privPkcs8, pubRaw, wasm.seal_to_key(pubRaw, m, ctx), ctx), m);
  }

  // Keypair made by the library is importable by WebCrypto and consistent (public matches private).
  const gen = wasm.generate_sealing_keypair();
  assert.equal(gen.publicKey.length, 65); assert.equal(gen.publicKey[0], 4);
  await subtle.importKey('pkcs8', gen.privateKey, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  await importPub(gen.publicKey);
  assert.deepEqual(wasm.open_sealed(gen.privateKey, await refSeal(gen.publicKey, msg, ctx), ctx), msg);
  assert.deepEqual(await refOpen(gen.privateKey, gen.publicKey, wasm.seal_to_key(gen.publicKey, msg, ctx), ctx), msg);

  // Unlock pattern: unwrap, import as a NON-EXTRACTABLE WebCrypto key, wipe the JS copy; the key still works.
  {
    const blob = wasm.wrap_private_key(gen.privateKey.slice(), pw.slice(), exportKey.slice(), 'alice-id');
    const bytes = wasm.unwrap_private_key(blob, pw.slice(), exportKey.slice(), 'alice-id');
    const locked = await subtle.importKey('pkcs8', bytes, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    bytes.fill(0);
    assert.equal(locked.extractable, false);
    await assert.rejects(() => subtle.exportKey('pkcs8', locked));
    const peer = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const viaLocked = Buffer.from(await subtle.deriveBits({ name: 'ECDH', public: peer.publicKey }, locked, 256));
    const viaPlain = Buffer.from(await subtle.deriveBits({ name: 'ECDH', public: peer.publicKey },
      await subtle.importKey('pkcs8', gen.privateKey, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']), 256));
    assert.deepEqual(viaLocked, viaPlain);
  }

  // Context, recipient, tamper and curve checks through the real WASM.
  throwsCode(() => wasm.open_sealed(privPkcs8, sealedByWasm, enc.encode('bbn/headshot/v1/bob-id')), 'DECRYPT_FAILED');
  throwsCode(() => wasm.open_sealed(gen.privateKey, sealedByWasm, ctx), 'DECRYPT_FAILED');
  throwsCode(() => wasm.seal_to_key(pubRaw, msg, new Uint8Array()), 'EMPTY_CONTEXT');
  throwsCode(() => wasm.seal_to_key(new Uint8Array(65).fill(4), msg, ctx), 'BAD_PUBLIC_KEY');
  throwsCode(() => wasm.seal_to_key(pubRaw.slice(0, 64), msg, ctx), 'BAD_PUBLIC_KEY');
  throwsCode(() => wasm.open_sealed(new Uint8Array(10), sealedByWasm, ctx), 'BAD_PRIVATE_KEY');
  throwsCode(() => wasm.open_sealed(privPkcs8, sealedByWasm.slice(0, 40), ctx), 'BAD_SEALED');
  for (let i = 0; i < sealedByWasm.length; i++) {
    const t = Uint8Array.from(sealedByWasm); t[i] ^= 1;
    assert.throws(() => wasm.open_sealed(privPkcs8, t, ctx), (e) => ['BAD_SEALED', 'DECRYPT_FAILED'].includes(String(e)), `flip byte ${i}`);
  }

  // ---- Derived sealing key: independent re-derivation with WebCrypto HKDF, and the Python vectors ----
  for (const name of ['derive_sealing_keypair']) {
    assert.equal(typeof wasm[name], 'function', `missing export ${name}`);
  }
  const unhex = (h) => Uint8Array.from(h.match(/../g).map((b) => parseInt(b, 16)));
  const toHex = (b) => Buffer.from(b).toString('hex');
  const pyAccount = unhex('308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20a14403420004515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354');
  const d1 = wasm.derive_sealing_keypair(pyAccount, enc.encode('headshot/v1'));
  assert.equal(toHex(d1.publicKey), '04b94aae56c383e819caf53d1d6c1f04e156ba91a165c3f6c8e30efecb5ec01d46eefce1aa0969acd1a1b1547258d6937cb928e91df140b98b645bcaa41bba5e86');
  assert.equal(toHex(wasm.derive_sealing_keypair(pyAccount, enc.encode('other/v1')).publicKey), '04c2d81cadc078346c094f5f48ee47d9106577524da6ec995ef4ed13156c2c856b86bf870a0fefcf95dbcb74a635e384da9f7f6cea005c14c3a8a13525852992cc');
  const b64u = (s) => Buffer.from(s, 'base64url');
  const accountJwk = await subtle.exportKey('jwk', kp.privateKey);
  const reDerive = async (label) => {
    const ikm = await subtle.importKey('raw', b64u(accountJwk.d), 'HKDF', false, ['deriveBits']);
    const info = cat(u32(22), 'hmmly-keys/seal-key/v1', u32(label.length), label, [0]);
    return Buffer.from(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info }, ikm, 256));
  };
  for (const label of ['headshot/v1', 'other/v1', 'x']) {
    const derived = wasm.derive_sealing_keypair(privPkcs8, enc.encode(label));
    const imported = await subtle.importKey('pkcs8', derived.privateKey, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const jwk = await subtle.exportKey('jwk', imported);
    assert.equal(toHex(b64u(jwk.d)), toHex(await reDerive(label)), `scalar for ${label}`);
    assert.equal(toHex(derived.publicKey), toHex(cat([4], b64u(jwk.x), b64u(jwk.y))), `public for ${label}`);
    assert.notEqual(toHex(derived.publicKey), toHex(pubRaw), 'never the account key');
    assert.notEqual(toHex(b64u(jwk.d)), toHex(b64u(accountJwk.d)));
    const again = wasm.derive_sealing_keypair(privPkcs8, enc.encode(label));
    assert.equal(toHex(again.privateKey), toHex(derived.privateKey), 'deterministic');
    // Round trips with the derived pair, both implementations.
    assert.deepEqual(wasm.open_sealed(derived.privateKey, wasm.seal_to_key(derived.publicKey, msg, ctx), ctx), msg);
    assert.deepEqual(wasm.open_sealed(derived.privateKey, await refSeal(derived.publicKey, msg, ctx), ctx), msg);
    assert.deepEqual(await refOpen(derived.privateKey, derived.publicKey, wasm.seal_to_key(derived.publicKey, msg, ctx), ctx), msg);
    throwsCode(() => wasm.open_sealed(privPkcs8, wasm.seal_to_key(derived.publicKey, msg, ctx), ctx), 'DECRYPT_FAILED');
  }
  assert.notEqual(toHex(wasm.derive_sealing_keypair(privPkcs8, enc.encode('a')).publicKey), toHex(wasm.derive_sealing_keypair(privPkcs8, enc.encode('b')).publicKey));
  throwsCode(() => wasm.derive_sealing_keypair(privPkcs8, new Uint8Array()), 'EMPTY_LABEL');
  throwsCode(() => wasm.derive_sealing_keypair(privPkcs8, new Uint8Array(1025)), 'TOO_LARGE');
  throwsCode(() => wasm.derive_sealing_keypair(new Uint8Array(40), enc.encode('x')), 'BAD_PRIVATE_KEY');
  console.log('wasm smoke test (derived sealing key, WebCrypto re-derivation): ok');
  console.log('wasm smoke test (sealed box, independent WebCrypto implementation): ok');
})().catch((e) => { console.error(e); process.exit(1); });

console.log('wasm smoke test: ok');
