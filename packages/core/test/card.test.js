import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import {
  generateKeys,
  signCard,
  verifyCard,
  rotateCard,
  computeKid,
  signingInput,
  toBase64url,
  fromBase64url,
  canonicalize,
  ALG_HYBRID,
  CARD_TYPE,
  createHandover,
  ed25519Message,
} from '../src/index.js';

// TEST-ONLY deterministic keys (fixed seeds). Never use these anywhere else.
const seed = (n) => new Uint8Array(32).fill(n);
const KEYS = generateKeys({ ed25519Seed: seed(1), mldsa65Seed: seed(2) });
const KEYS2 = generateKeys({ ed25519Seed: seed(3), mldsa65Seed: seed(4) });
const KEYS3 = generateKeys({ ed25519Seed: seed(5), mldsa65Seed: seed(6) });

const T0 = Date.parse('2026-12-10T12:00:00Z');
const NOW = T0 + 60 * 60 * 1000; // one hour after signing
const DAY = 24 * 60 * 60 * 1000;

const CARD = {
  agent_name: 'urn:agent:example:travel-planner',
  label: 'Travel Planner',
  description: 'Plans trips.',
  version: '1.0.0',
  url: 'https://agents.example.org/travel',
  skills: [{ id: 'plan', description: 'Plan an itinerary', inputModes: ['text'] }],
  capabilities: { streaming: false, price: 0.5 },
};

const sign = (card = CARD, keys = KEYS, opts = {}) =>
  signCard(card, keys, { createdAt: T0, expiresAt: T0 + 30 * DAY, ...opts });
const verify = (c, opts = {}) => verifyCard(c, { now: NOW, ...opts });
const clone = (x) => JSON.parse(JSON.stringify(x));
const failed = (r) => r.checks.filter((c) => !c.ok).map((c) => c.name);

test('generateKeys sizes', () => {
  const k = generateKeys();
  assert.equal(k.ed25519.publicKey.length, 32);
  assert.equal(k.ed25519.secretKey.length, 32);
  assert.equal(k.mldsa65.publicKey.length, 1952);
  assert.equal(k.mldsa65.secretKey.length, 4032);
  assert.notDeepEqual(generateKeys().mldsa65.publicKey, k.mldsa65.publicKey);
  // deterministic with seeds
  assert.deepEqual(generateKeys({ ed25519Seed: seed(1), mldsa65Seed: seed(2) }).mldsa65.publicKey, KEYS.mldsa65.publicKey);
});

test('round trip: sign then verify gives pq-hybrid', () => {
  const signed = sign();
  assert.equal(signed.proof.alg, ALG_HYBRID);
  assert.equal(signed.proof.kid, computeKid(KEYS.ed25519.publicKey, KEYS.mldsa65.publicKey));
  assert.equal(signed.keys.kid, signed.proof.kid);
  assert.equal(signed.proof.created, '2026-12-10T12:00:00.000Z');
  assert.equal(signed.proof.expires, '2027-01-09T12:00:00.000Z');
  assert.match(signed.proof.sigEd25519, /^[A-Za-z0-9_-]+$/);
  assert.equal(fromBase64url(signed.proof.sigMlDsa65).length, 3309);
  const r = verify(signed);
  assert.equal(r.valid, true, JSON.stringify(failed(r)));
  assert.equal(r.level, 'pq-hybrid');
  assert.equal(r.kid, signed.proof.kid);
  for (const name of ['format', 'alg', 'keys', 'kid', 'created', 'expires', 'ed25519-signature', 'mldsa65-signature', 'hybrid-required']) {
    assert.ok(r.checks.some((c) => c.name === name && c.ok), name);
  }
  for (const c of r.checks) assert.equal(typeof c.detail, 'string');
  // signCard does not mutate its input
  assert.equal(CARD.proof, undefined);
  assert.equal(CARD.keys, undefined);
});

test('survives a JSON wire round trip and key reordering', () => {
  const signed = sign();
  const wire = JSON.parse(JSON.stringify(signed));
  // rebuild with reversed key order everywhere
  const reverse = (v) =>
    Array.isArray(v) ? v.map(reverse) : v && typeof v === 'object'
      ? Object.fromEntries(Object.keys(v).reverse().map((k) => [k, reverse(v[k])])) : v;
  assert.equal(verify(reverse(wire)).valid, true);
  // re-serialized with whitespace and parsed back
  assert.equal(verify(JSON.parse(JSON.stringify(wire, null, 2))).valid, true);
});

test('signing input is the JCS of the card plus proof metadata, without signatures', () => {
  const signed = sign();
  const { proof, ...rest } = signed;
  const expected = canonicalize({
    ...rest,
    proof: { alg: proof.alg, kid: proof.kid, created: proof.created, expires: proof.expires },
  });
  assert.equal(new TextDecoder().decode(signingInput(signed)), expected);
  assert.equal(rest.type, CARD_TYPE); // signCard adds the default card type
  // both signatures cover exactly these bytes, domain separated by the document type
  const msg = new TextEncoder().encode(expected);
  const edMsg = new Uint8Array([...new TextEncoder().encode(CARD_TYPE), 0, ...msg]);
  assert.deepEqual(ed25519Message(CARD_TYPE, msg), edMsg);
  assert.equal(ed25519.verify(fromBase64url(proof.sigEd25519), edMsg, KEYS.ed25519.publicKey), true);
  assert.equal(ed25519.verify(fromBase64url(proof.sigEd25519), msg, KEYS.ed25519.publicKey), false);
  const context = new TextEncoder().encode(CARD_TYPE);
  assert.equal(ml_dsa65.verify(fromBase64url(proof.sigMlDsa65), msg, KEYS.mldsa65.publicKey, { context }), true);
  assert.equal(ml_dsa65.verify(fromBase64url(proof.sigMlDsa65), msg, KEYS.mldsa65.publicKey), false);
});

test('tamper: changing any card field is detected', () => {
  const signed = sign();
  const mutations = [
    (c) => { c.label = 'Travel Planner Pro'; },
    (c) => { c.url = 'https://evil.example/travel'; },
    (c) => { c.skills[0].id = 'pay'; },
    (c) => { c.skills.push({ id: 'extra' }); },
    (c) => { c.capabilities.price = 0.05; },
    (c) => { c.capabilities.streaming = true; },
    (c) => { c.newField = 'x'; },
    (c) => { delete c.description; },
    (c) => { c.version = '1.0.0 '; },
  ];
  for (const [i, m] of mutations.entries()) {
    const t = clone(signed);
    m(t);
    const r = verify(t);
    assert.equal(r.valid, false, `mutation ${i}`);
    assert.equal(r.level, 'invalid', `mutation ${i}`);
    assert.deepEqual(failed(r), ['ed25519-signature'], `mutation ${i}`);
  }
});

test('tamper: proof metadata is bound (created, expires, extra proof fields)', () => {
  const signed = sign();
  const muts = [
    (p) => { p.expires = '2027-01-20T12:00:00.000Z'; },
    (p) => { p.created = '2026-12-10T11:00:00.000Z'; },
    (p) => { p.note = 'added after signing'; },
  ];
  for (const [i, m] of muts.entries()) {
    const t = clone(signed);
    m(t.proof);
    const r = verify(t);
    assert.equal(r.level, 'invalid', `proof mutation ${i}`);
    assert.ok(failed(r).includes('ed25519-signature'), `proof mutation ${i}`);
  }
});

test('tamper: signature bit flips are detected for each algorithm', () => {
  const signed = sign();
  const flip = (b64) => { const b = fromBase64url(b64); b[10] ^= 1; return toBase64url(b); };
  const a = clone(signed);
  a.proof.sigEd25519 = flip(a.proof.sigEd25519);
  assert.deepEqual(failed(verify(a)), ['ed25519-signature']);
  const b = clone(signed);
  b.proof.sigMlDsa65 = flip(b.proof.sigMlDsa65);
  assert.deepEqual(failed(verify(b)), ['mldsa65-signature']);
  assert.equal(verify(b).level, 'invalid');
});

test('tamper: swapped keys are detected', () => {
  const signed = sign();
  const other = sign(CARD, KEYS2);
  // swap the ML-DSA key only (kid no longer matches)
  const a = clone(signed);
  a.keys.mldsa65 = other.keys.mldsa65;
  assert.deepEqual(failed(verify(a)), ['kid']);
  // swap ML-DSA key and recompute kid everywhere: signatures no longer match
  const b = clone(signed);
  b.keys.mldsa65 = other.keys.mldsa65;
  b.keys.kid = b.proof.kid = computeKid(KEYS.ed25519.publicKey, KEYS2.mldsa65.publicKey);
  assert.equal(verify(b).level, 'invalid');
  assert.ok(failed(verify(b)).includes('ed25519-signature'));
  // swap the whole key block and kid: signatures were made by other keys
  const c = clone(signed);
  c.keys = other.keys;
  c.proof.kid = other.proof.kid;
  assert.equal(verify(c).level, 'invalid');
  // graft another card's ML-DSA signature + key onto this card
  const d = clone(signed);
  d.proof.sigMlDsa65 = other.proof.sigMlDsa65;
  assert.deepEqual(failed(verify(d)), ['mldsa65-signature']);
  // wrong-length key or garbage base64url never throws, it fails
  const e = clone(signed);
  e.keys.ed25519 = 'AAAA';
  assert.deepEqual(failed(verify(e)), ['keys']);
  const f = clone(signed);
  f.proof.sigEd25519 = 'not base64url!';
  assert.deepEqual(failed(verify(f)), ['ed25519-signature']);
});

test('downgrade: stripping the ML-DSA signature never yields pq-hybrid', () => {
  const signed = sign();
  // 1. just delete the PQ signature
  const a = clone(signed);
  delete a.proof.sigMlDsa65;
  const ra = verify(a);
  assert.equal(ra.level, 'invalid');
  assert.equal(ra.valid, false);
  assert.match(ra.checks.find((c) => c.name === 'mldsa65-signature').detail, /downgrade/);
  // even with requireHybrid:false it stays invalid (the signer declared hybrid)
  assert.equal(verify(a, { requireHybrid: false }).level, 'invalid');

  // 2. delete PQ sig and relabel alg as ed25519: Ed25519 sig covered alg, so it breaks
  const b = clone(signed);
  delete b.proof.sigMlDsa65;
  b.proof.alg = 'ed25519';
  assert.equal(verify(b).level, 'invalid');

  // 3. also drop the PQ key and recompute the classical kid: Ed25519 sig still breaks
  const c = clone(signed);
  delete c.proof.sigMlDsa65;
  delete c.keys.mldsa65;
  c.proof.alg = 'ed25519';
  c.keys.kid = c.proof.kid = computeKid(KEYS.ed25519.publicKey);
  const rc = verify(c, { requireHybrid: false });
  assert.equal(rc.level, 'invalid');
  assert.ok(failed(rc).includes('ed25519-signature'));

  // 4. empty-string or null PQ signature
  for (const v of ['', null]) {
    const d = clone(signed);
    d.proof.sigMlDsa65 = v;
    assert.equal(verify(d).level, 'invalid');
  }

  // 5. unknown alg
  const e = clone(signed);
  e.proof.alg = 'none';
  assert.deepEqual(failed(verify(e)), ['alg']);
});

test('classical-only card: level classical-only, rejected when hybrid is required', () => {
  const classic = sign(CARD, KEYS, { classicalOnly: true });
  assert.equal(classic.proof.alg, 'ed25519');
  assert.equal(classic.keys.mldsa65, undefined);
  assert.equal(classic.proof.sigMlDsa65, undefined);
  const r = verify(classic);
  assert.equal(r.level, 'classical-only');
  assert.equal(r.valid, false);
  assert.deepEqual(failed(r), ['hybrid-required']);
  const r2 = verify(classic, { requireHybrid: false });
  assert.equal(r2.level, 'classical-only');
  assert.equal(r2.valid, true);
  assert.ok(!r2.checks.some((c) => c.name === 'hybrid-required'));
  // a classical card that carries an ML-DSA key is suspicious and invalid
  const x = clone(classic);
  x.keys.mldsa65 = toBase64url(KEYS.mldsa65.publicKey);
  assert.equal(verify(x, { requireHybrid: false }).level, 'invalid');
});

test('expiry and created checks', () => {
  const signed = sign(CARD, KEYS, { expiresAt: T0 + DAY });
  assert.equal(verify(signed, { now: T0 + DAY - 1000 }).valid, true);
  const late = verify(signed, { now: T0 + 2 * DAY });
  assert.equal(late.level, 'invalid');
  assert.deepEqual(failed(late), ['expires']);
  assert.match(late.checks.find((c) => c.name === 'expires').detail, /expired/);
  // created in the future (beyond 5 min skew)
  const early = verify(signed, { now: T0 - 10 * 60 * 1000 });
  assert.deepEqual(failed(early), ['created']);
  // inside skew is fine
  assert.equal(verify(signed, { now: T0 - 60 * 1000 }).valid, true);
  assert.equal(verify(signed, { now: T0 - 60 * 1000, clockSkewMs: 0 }).valid, false);
  // now accepts Date and ISO string
  assert.equal(verify(signed, { now: new Date(T0 + 1000) }).valid, true);
  assert.equal(verify(signed, { now: '2026-12-10T13:00:00Z' }).valid, true);
  // signer refuses expires <= created
  assert.throws(() => sign(CARD, KEYS, { expiresAt: T0 }), /after created/);
  // malformed timestamps
  const bad = clone(signed);
  bad.proof.created = 'yesterday';
  assert.deepEqual(failed(verify(bad)), ['created']);
});

test('opts.kid is an assertion on the derived kid', () => {
  const kid = computeKid(KEYS.ed25519.publicKey, KEYS.mldsa65.publicKey);
  assert.equal(sign(CARD, KEYS, { kid }).proof.kid, kid);
  assert.throws(() => sign(CARD, KEYS, { kid: 'something-else' }), /does not match/);
});

test('trustedKids pinning', () => {
  const signed = sign();
  assert.equal(verify(signed, { trustedKids: [signed.proof.kid] }).valid, true);
  const r = verify(signed, { trustedKids: ['other'] });
  assert.equal(r.valid, false);
  assert.deepEqual(failed(r), ['trusted-kid']);
  assert.equal(verify(signed, { trustedKids: [] }).valid, false);
});

test('key rotation: signed handover chain lets pinned old kids trust the new key', () => {
  const v1 = sign();
  const kid1 = v1.proof.kid;
  const v2 = rotateCard(v1, KEYS, KEYS2, { createdAt: T0 + DAY, expiresAt: T0 + 31 * DAY });
  const kid2 = v2.proof.kid;
  assert.notEqual(kid1, kid2);
  assert.equal(v2.keys.previousKeys.length, 1);
  assert.equal(v2.keys.previousKeys[0].kid, kid1);
  assert.equal(v2.keys.previousKeys[0].handover.to, kid2);
  const later = T0 + 2 * DAY;
  const r2 = verifyCard(v2, { now: later, trustedKids: [kid1] });
  assert.equal(r2.valid, true, JSON.stringify(failed(r2)));
  assert.match(r2.checks.find((c) => c.name === 'trusted-kid').detail, /rotation/);

  // second rotation: chain of two
  const v3 = rotateCard(v2, KEYS2, KEYS3, { createdAt: T0 + 2 * DAY, expiresAt: T0 + 32 * DAY });
  assert.deepEqual(v3.keys.previousKeys.map((e) => e.kid), [kid2, kid1]);
  assert.equal(verifyCard(v3, { now: T0 + 3 * DAY, trustedKids: [kid1] }).valid, true);

  // tampered handover signature
  const t = clone(v3);
  const s = fromBase64url(t.keys.previousKeys[1].handover.sigMlDsa65);
  s[0] ^= 1;
  t.keys.previousKeys[1].handover.sigMlDsa65 = toBase64url(s);
  // the card signature covers previousKeys, so re-sign as an attacker holding the NEW key would
  const resigned = signCard(t, KEYS3, { createdAt: T0 + 2 * DAY, expiresAt: T0 + 32 * DAY });
  const rt = verifyCard(resigned, { now: T0 + 3 * DAY });
  assert.deepEqual(failed(rt), ['key-rotation']);
  assert.match(rt.checks.find((c) => c.name === 'key-rotation').detail, /ML-DSA-65 handover/);

  // forged handover: attacker with their own keys claims to succeed kid1
  const evil = generateKeys();
  const forged = clone(v2);
  forged.keys.previousKeys = [{ ...forged.keys.previousKeys[0], handover: { ...forged.keys.previousKeys[0].handover } }];
  const evilCard = signCard(forged, evil, { createdAt: T0 + DAY, expiresAt: T0 + 31 * DAY });
  const re = verifyCard(evilCard, { now: later, trustedKids: [kid1] });
  assert.equal(re.valid, false);
  assert.ok(failed(re).includes('key-rotation')); // handover.to points at kid2, not the attacker kid

  // dropping previousKeys from a rotated card breaks the card signature
  const dropped = clone(v2);
  delete dropped.keys.previousKeys;
  assert.equal(verifyCard(dropped, { now: later }).level, 'invalid');
});

test('verifyCard never throws on garbage', () => {
  for (const g of [null, undefined, 42, 'card', [], {}, { proof: {} }, { proof: 1, keys: {} },
    { proof: { alg: ALG_HYBRID }, keys: {} }, { proof: { alg: ALG_HYBRID }, keys: [] },
    { keys: {}, proof: { alg: ALG_HYBRID }, bad: 1n }]) {
    const r = verifyCard(g, { now: NOW });
    assert.equal(r.valid, false);
    assert.equal(r.level, 'invalid');
    assert.ok(r.checks.length >= 1);
  }
});

test('signCard input validation', () => {
  assert.throws(() => signCard(null, KEYS), TypeError);
  assert.throws(() => signCard([], KEYS), TypeError);
  assert.throws(() => signCard(CARD, { ed25519: KEYS.ed25519 }), /mldsa65 required/);
  assert.throws(() => signCard({ x: NaN }, KEYS));
  // re-signing replaces an existing proof
  const twice = sign(sign(), KEYS);
  assert.equal(verify(twice).valid, true);
});

test('domain separation: a document of one type never passes as another', () => {
  const offer = sign({ type: 'pq-agent-offer/v1', supplier: 'urn:x', unit_price: 1 });
  const card = sign();
  assert.equal(verify(offer, { expectedType: 'pq-agent-offer/v1' }).valid, true);
  const asCard = verify(offer, { expectedType: CARD_TYPE });
  assert.deepEqual(failed(asCard), ['type']);
  const asOffer = verify(card, { expectedType: 'pq-agent-offer/v1', trustedKids: [card.proof.kid] });
  assert.deepEqual(failed(asOffer), ['type']);
  // relabelling the type breaks both signatures (type is in the JSON and in the domain prefix / context)
  const relabeled = clone(card);
  relabeled.type = 'pq-agent-offer/v1';
  assert.ok(failed(verify(relabeled)).includes('ed25519-signature'));
  // a missing or bad type is refused
  const untyped = clone(card);
  delete untyped.type;
  assert.deepEqual(failed(verify(untyped)), ['type']);
  assert.throws(() => sign({ type: 'bad type with spaces' }), /type/);
});

test('maximum validity: default 90 days, configurable', () => {
  const long = sign(CARD, KEYS, { expiresAt: T0 + 120 * DAY });
  const r = verify(long);
  assert.deepEqual(failed(r), ['expires']);
  assert.match(r.checks.find((c) => c.name === 'expires').detail, /exceeds the 90-day limit/);
  assert.equal(verify(long, { maxValidityMs: 365 * DAY }).valid, true);
  assert.equal(verify(sign(CARD, KEYS, { expiresAt: T0 + 90 * DAY })).valid, true);
  // the reviewer's example: 1971 to 2099
  const decades = signCard(CARD, KEYS, { createdAt: '1971-01-01T00:00:00Z', expiresAt: '2099-01-01T00:00:00Z' });
  assert.equal(verifyCard(decades, { now: NOW }).valid, false);
});

test('key rotation: handover notAfter bounds the window and pinnedVia drives the ratchet', () => {
  const v1 = sign();
  const kid1 = v1.proof.kid;
  const v2 = rotateCard(v1, KEYS, KEYS2, { createdAt: T0 + DAY, expiresAt: T0 + 31 * DAY });
  const h = v2.keys.previousKeys[0].handover;
  assert.equal(Date.parse(h.notAfter) - Date.parse(h.at), 30 * DAY);
  const ok = verifyCard(v2, { now: T0 + 2 * DAY, trustedKids: [kid1] });
  assert.equal(ok.valid, true);
  assert.equal(ok.pinnedVia, kid1);
  assert.equal(verifyCard(v2, { now: T0 + 2 * DAY, trustedKids: [v2.proof.kid] }).pinnedVia, v2.proof.kid);
  // past notAfter the old pin no longer reaches the new key, but unpinned verification still passes
  const v2b = rotateCard(v1, KEYS, KEYS2, { createdAt: T0 + DAY, expiresAt: T0 + 61 * DAY });
  const stale = verifyCard(v2b, { now: T0 + 40 * DAY, trustedKids: [kid1] });
  assert.deepEqual(failed(stale), ['trusted-kid']);
  assert.match(stale.checks.find((c) => c.name === 'trusted-kid').detail, /notAfter/);
  assert.equal(verifyCard(v2b, { now: T0 + 40 * DAY }).valid, true);
  // notAfter is signed: extending it breaks the handover signature
  const ext = clone(v2);
  ext.keys.previousKeys[0].handover.notAfter = new Date(T0 + 80 * DAY).toISOString();
  const reSigned = signCard(ext, KEYS2, { createdAt: T0 + DAY, expiresAt: T0 + 31 * DAY });
  assert.deepEqual(failed(verifyCard(reSigned, { now: T0 + 2 * DAY })), ['key-rotation']);
  // a handover window longer than 90 days is refused at creation
  assert.throws(() => createHandover(KEYS, 'x', { at: T0, notAfter: T0 + 91 * DAY }), /90 days/);
  // fork: someone holding the old key hands over to their own key. A verifier that still pins
  // kid1 accepts it (documented limit); one that ratcheted to kid2 after seeing v2 refuses it.
  const evil = generateKeys();
  const fork = rotateCard(v1, KEYS, evil, { createdAt: T0 + 3 * DAY, expiresAt: T0 + 33 * DAY });
  assert.equal(verifyCard(fork, { now: T0 + 4 * DAY, trustedKids: [kid1] }).valid, true);
  assert.deepEqual(failed(verifyCard(fork, { now: T0 + 4 * DAY, trustedKids: [v2.proof.kid] })), ['trusted-kid']);
});
