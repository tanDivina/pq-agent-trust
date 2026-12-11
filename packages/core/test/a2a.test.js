import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import { generateKeys, signA2ACard, verifyA2ACard, canonicalize, computeKid, toBase64url, fromBase64url } from '../src/index.js';

// TEST-ONLY deterministic keys.
const KEYS = generateKeys({ ed25519Seed: new Uint8Array(32).fill(7), mldsa65Seed: new Uint8Array(32).fill(8) });
const CARD = {
  name: 'Isla Cacao',
  description: 'Quotes 100% cacao paste.',
  version: '1.0.0',
  supportedInterfaces: [{ url: 'https://isla.example/isla_cacao_supplier', protocolBinding: 'nsdeploy-network', protocolVersion: '1.0' }],
  capabilities: {},
  defaultInputModes: ['text/plain'],
  defaultOutputModes: ['text/plain'],
  skills: [{ id: 'quote', name: 'Quote', description: 'Quote a price', tags: ['cacao'] }],
};

test('A2A export: two JWS entries over the JCS payload, same kid', () => {
  const signed = signA2ACard(CARD, KEYS);
  const kid = computeKid(KEYS.ed25519.publicKey, KEYS.mldsa65.publicKey);
  assert.equal(signed.signatures.length, 2);
  const headers = signed.signatures.map((s) => JSON.parse(new TextDecoder().decode(fromBase64url(s.protected))));
  assert.deepEqual(headers.map((h) => h.alg), ['EdDSA', 'ML-DSA-65']);
  assert.ok(headers.every((h) => h.kid === kid && h.typ === 'JOSE'));
  // RFC 7515 signing input: ASCII(protected || '.' || base64url(JCS(card without signatures)))
  const input = new TextEncoder().encode(`${signed.signatures[0].protected}.${toBase64url(new TextEncoder().encode(canonicalize(CARD)))}`);
  assert.equal(ed25519.verify(fromBase64url(signed.signatures[0].signature), input, KEYS.ed25519.publicKey), true);
  const r = verifyA2ACard(JSON.parse(JSON.stringify(signed)), { trustedKids: [kid] });
  assert.equal(r.valid, true, r.detail);
});

test('A2A export: tampering, a dropped ML-DSA entry, or a key swap fail', () => {
  const signed = signA2ACard(CARD, KEYS);
  const t = JSON.parse(JSON.stringify(signed));
  t.name = 'Mallory';
  assert.equal(verifyA2ACard(t).valid, false);
  const one = { ...signed, signatures: [signed.signatures[0]] };
  assert.match(verifyA2ACard(one).detail, /both/);
  const other = generateKeys();
  const swapped = JSON.parse(JSON.stringify(signed));
  swapped.signatures[1].header.jwk.pub = toBase64url(other.mldsa65.publicKey);
  assert.equal(verifyA2ACard(swapped).valid, false);
  assert.equal(verifyA2ACard(signed, { trustedKids: ['x'] }).valid, false);
  assert.equal(verifyA2ACard(null).valid, false);
});
