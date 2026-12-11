// Known-answer tests for the ML-DSA-65 implementation we depend on
// (@noble/post-quantum), using NIST ACVP-Server FIPS 204 vectors.
// The npm package does not ship its test vectors, so a small subset is vendored
// in test/vectors/mldsa65-acvp.json (source URL inside the file).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';

const kat = JSON.parse(readFileSync(new URL('./vectors/mldsa65-acvp.json', import.meta.url), 'utf8'));
const up = (b) => bytesToHex(b).toUpperCase();

test('ML-DSA-65 sizes match FIPS 204 Table 2', () => {
  assert.equal(ml_dsa65.lengths.publicKey, 1952);
  assert.equal(ml_dsa65.lengths.secretKey, 4032);
  assert.equal(ml_dsa65.lengths.signature, 3309);
});

for (const v of kat.keyGen) {
  test(`ACVP ML-DSA-65 keyGen tcId ${v.tcId}`, () => {
    const { publicKey, secretKey } = ml_dsa65.keygen(hexToBytes(v.seed));
    assert.equal(bytesToHex(sha256(publicKey)), v.pkSha256);
    assert.equal(bytesToHex(sha256(secretKey)), v.skSha256);
  });
}

for (const v of kat.sigGen) {
  test(`ACVP ML-DSA-65 sigGen (deterministic, pure, with context) tcId ${v.tcId}`, () => {
    const msg = hexToBytes(v.message);
    const context = hexToBytes(v.context);
    const sig = ml_dsa65.sign(msg, hexToBytes(v.sk), { context, extraEntropy: false });
    assert.equal(up(sig), v.signature);
    assert.equal(ml_dsa65.verify(sig, msg, hexToBytes(v.pk), { context }), true);
    // wrong context or flipped message bit must fail
    assert.equal(ml_dsa65.verify(sig, msg, hexToBytes(v.pk)), false);
    const bad = msg.slice();
    bad[0] ^= 1;
    assert.equal(ml_dsa65.verify(sig, bad, hexToBytes(v.pk), { context }), false);
  });
}
