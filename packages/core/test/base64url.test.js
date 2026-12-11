import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toBase64url, fromBase64url } from '../src/base64url.js';

const enc = new TextEncoder();

test('RFC 4648 section 10 vectors (base64url, unpadded)', () => {
  const v = [['', ''], ['f', 'Zg'], ['fo', 'Zm8'], ['foo', 'Zm9v'], ['foob', 'Zm9vYg'], ['fooba', 'Zm9vYmE'], ['foobar', 'Zm9vYmFy']];
  for (const [plain, b64] of v) {
    assert.equal(toBase64url(enc.encode(plain)), b64);
    assert.deepEqual(fromBase64url(b64), enc.encode(plain));
  }
});

test('url-safe alphabet and random round trip', () => {
  assert.equal(toBase64url(new Uint8Array([0xfb, 0xff, 0xbf])), '-_-_');
  for (let n = 0; n < 70; n++) {
    const b = crypto.getRandomValues(new Uint8Array(n));
    assert.deepEqual(fromBase64url(toBase64url(b)), b);
  }
});

test('strict decoding rejects padding, std alphabet, bad length, non-canonical bits', () => {
  assert.throws(() => fromBase64url('Zg=='));
  assert.throws(() => fromBase64url('+/+/'));
  assert.throws(() => fromBase64url('Z'));
  assert.throws(() => fromBase64url('Zh')); // 'Zh' has non-zero trailing bits, only 'Zg' is canonical for "f"
  assert.throws(() => fromBase64url('Zm 9v'));
  assert.throws(() => fromBase64url(42));
});
