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

console.log('wasm smoke test: ok');
