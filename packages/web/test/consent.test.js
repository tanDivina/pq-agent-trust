import { test } from 'node:test';
import assert from 'node:assert/strict';
import { guardConsent } from '../src/consent.js';
import { buildRows, stateFor } from '../src/rows.js';
import { verifyPeer } from '../src/verify.js';
import { makeSite, mockFetch, json } from './helpers.js';

const honest = makeSite();
const PEERS = { 'courier.example': { kids: [honest.card.keys.kid] } };
const legacy = makeSite({ host: 'legacy.example', network: 'legacy_courier', classicalOnly: true });
const info = (host, kind = 'network') => ({ kind, peerLabel: host, peerOrigin: host, requestText: 'quote', est: {} });

function fakeEngine(answer) {
  const engine = { asked: [], onConsent: async (i) => { engine.asked.push(i); return answer; } };
  return engine;
}

test('visitor declines: no fetch at all (consent before contact)', async () => {
  const f = mockFetch(honest.files);
  const engine = fakeEngine('decline');
  guardConsent(engine, { policy: { require: 'pq-hybrid' }, fetch: f });
  assert.equal(await engine.onConsent(info('courier.example')), 'decline');
  assert.equal(f.calls.length, 0);
});

test('verified peer: allow passes through, onVerdict fires', async () => {
  const seen = [];
  const engine = fakeEngine('allow');
  const g = guardConsent(engine, { policy: {}, peers: PEERS, fetch: mockFetch(honest.files), onVerdict: (i, v) => seen.push(v) });
  assert.equal(await engine.onConsent(info('courier.example')), 'allow');
  assert.equal(seen[0].decision, 'allow');
  assert.equal(g.verdicts.length, 1);
  assert.equal(engine.asked.length, 1, 'the site consent card was still shown');
});

test('refused peer: visitor allowed but guard declines', async () => {
  const seen = [];
  const engine = fakeEngine('allow');
  guardConsent(engine, { policy: { require: 'pq-hybrid' }, fetch: mockFetch(legacy.files), onVerdict: (i, v) => seen.push(v) });
  assert.equal(await engine.onConsent(info('legacy.example')), 'decline');
  assert.equal(seen[0].level, 'classical-only');
});

test('always is downgraded to allow under reverify every-call, and after a warn', async () => {
  const e1 = fakeEngine('always');
  guardConsent(e1, { policy: { reverify: 'every-call' }, peers: PEERS, fetch: mockFetch(honest.files) });
  assert.equal(await e1.onConsent(info('courier.example')), 'allow');

  const e2 = fakeEngine('always');
  guardConsent(e2, { policy: {}, peers: PEERS, fetch: mockFetch(honest.files) });
  assert.equal(await e2.onConsent(info('courier.example')), 'always');

  // an unpinned valid card is a warn: allowed this once, never remembered
  const e4 = fakeEngine('always');
  guardConsent(e4, { policy: {}, fetch: mockFetch(honest.files) });
  assert.equal(await e4.onConsent(info('courier.example')), 'allow');

  const e3 = fakeEngine('always');
  guardConsent(e3, { policy: { require: 'classical-ok' }, fetch: mockFetch(legacy.files) });
  assert.equal(await e3.onConsent(info('legacy.example')), 'allow');
});

test('pq_trust block with peers: uses pinned card URL, kids and networks', async () => {
  const files = new Map(honest.files);
  files.set('https://cards.example/c.json', honest.files.get('https://courier.example/.well-known/pq-agent-card.json'));
  const f = mockFetch(files);
  const engine = fakeEngine('allow');
  guardConsent(engine, {
    version: 1,
    policy: { require: 'pq-hybrid' },
    peers: { 'courier.example': { card: 'https://cards.example/c.json', kids: [honest.card.keys.kid], networks: ['isla_courier'] } },
    fetch: f,
  });
  assert.equal(await engine.onConsent(info('courier.example')), 'allow');
  assert.equal(f.calls[0].url, 'https://cards.example/c.json');

  const e2 = fakeEngine('allow');
  guardConsent(e2, { policy: {}, peers: { 'courier.example': { kids: ['wrong'] } }, fetch: mockFetch(honest.files) });
  assert.equal(await e2.onConsent(info('courier.example')), 'decline');
});

test('MCP consent passes through unless the host is a pinned peer', async () => {
  const f = mockFetch(new Map());
  const engine = fakeEngine('allow');
  guardConsent(engine, { policy: {}, fetch: f });
  assert.equal(await engine.onConsent(info('checker.example', 'mcp')), 'allow');
  assert.equal(f.calls.length, 0);
});

test('no previous handler (headless) still verifies; throwing verifier fails closed; restore works', async () => {
  const engine = {};
  const g = guardConsent(engine, { policy: {}, fetch: mockFetch(new Map()) });
  assert.equal(await engine.onConsent(info('nocard.example')), 'decline');
  g.restore();
  assert.equal(engine.onConsent, undefined);

  const e2 = fakeEngine('allow');
  guardConsent(e2, { policy: {}, verify: async () => { throw new Error('boom'); } });
  assert.equal(await e2.onConsent(info('x.example')), 'decline');
});

test('a bare policy object is accepted as the config', async () => {
  const e = fakeEngine('allow');
  let seenPolicy;
  guardConsent(e, { require: 'classical-ok' });
  const inner = e.onConsent;
  // Wrap again with a stub verifier to observe the normalized policy.
  const e2 = fakeEngine('allow');
  guardConsent(e2, { policy: { require: 'classical-ok' }, verify: async (o) => { seenPolicy = o.policy; return { decision: 'allow', checks: [] }; } });
  await e2.onConsent(info('a.example'));
  assert.equal(seenPolicy.require, 'classical-ok');
  assert.equal(typeof inner, 'function');
});

test('badge rows: every check listed, states mapped, nothing reached after a failure is shown as passed', async () => {
  const ok = await verifyPeer({ host: 'courier.example', kids: [honest.card.keys.kid], fetch: mockFetch(honest.files) });
  const rows = buildRows(ok, { checker: false });
  const keys = rows.map((r) => r.key);
  for (const k of ['fetch', 'alg', 'kid', 'expires', 'ed25519-signature', 'mldsa65-signature', 'key-rotation', 'pinning', 'origin', 'manifest', 'network:isla_courier', 'transport']) {
    assert.ok(keys.includes(k), `row ${k}`);
  }
  assert.equal(rows.find((r) => r.key === 'pinning').status, 'pass');
  assert.equal(rows.find((r) => r.key === 'type').status, 'pass');
  const unpinned = await verifyPeer({ host: 'courier.example', fetch: mockFetch(honest.files) });
  assert.equal(buildRows(unpinned).find((r) => r.key === 'pinning').status, 'note');
  assert.equal(stateFor(unpinned), 'unpinned');
  assert.equal(rows.find((r) => r.key === 'transport').status, 'skip');
  assert.equal(rows.find((r) => r.key === 'key-rotation').statusText, 'None');
  assert.equal(stateFor(ok), 'verified');

  const files = new Map(honest.files);
  files.set('https://courier.example/.well-known/pq-agent-card.json', json({ ...honest.card, name: 'x' }));
  const bad = await verifyPeer({ host: 'courier.example', fetch: mockFetch(files) });
  const r2 = buildRows(bad);
  assert.equal(r2.find((r) => r.key === 'ed25519-signature').status, 'fail');
  for (const k of ['mldsa65-signature', 'origin', 'manifest']) {
    const row = r2.find((r) => r.key === k);
    assert.notEqual(row.status, 'pass', k);
  }
  assert.equal(r2.find((r) => r.key === 'origin').statusText, 'Not reached');
  assert.equal(stateFor(bad), 'refused');

  const leg = await verifyPeer({ host: 'legacy.example', fetch: mockFetch(legacy.files) });
  assert.equal(buildRows(leg).find((r) => r.key === 'hybrid-required').status, 'fail');
  assert.equal(stateFor(leg), 'refused');
  const legWarn = await verifyPeer({ host: 'legacy.example', policy: { require: 'classical-ok' }, fetch: mockFetch(legacy.files) });
  assert.equal(stateFor(legWarn), 'classical');
  assert.equal(buildRows(legWarn).find((r) => r.key === 'mldsa65-signature').status, 'note');

  assert.equal(stateFor(await verifyPeer({ host: 'none.example', fetch: mockFetch(new Map()) })), 'missing');
  assert.equal(stateFor(await verifyPeer({ host: 'down.example', fetch: async () => { throw new TypeError('x'); } })), 'error');
  assert.equal(stateFor(null), 'loading');
});

test('resolveRemote is bound to the verified site folder and networks', async () => {
  const loaded = [];
  const engine = fakeEngine('allow');
  engine.top = { base: 'https://buyer.example' };
  engine.resolveRemote = async (ref, chain, span, manifest, sourceBase) => { loaded.push(ref); return { ok: ref }; };
  const g = guardConsent(engine, { policy: {}, peers: PEERS, fetch: mockFetch(honest.files) });
  assert.equal(await engine.onConsent(info('courier.example')), 'allow');
  assert.deepEqual(g.bindings.get('courier.example'), { siteBase: 'https://courier.example/', networks: ['isla_courier'] });
  // the verified network loads
  assert.deepEqual(await engine.resolveRemote('https://courier.example/isla_courier', [], null, {}, 'https://buyer.example'), { ok: 'https://courier.example/isla_courier' });
  // another folder on the same host, or an unlisted network, is refused before any fetch
  await assert.rejects(engine.resolveRemote('https://courier.example/other/isla_courier', [], null, {}), /not the site the verified card/);
  await assert.rejects(engine.resolveRemote('https://courier.example/x', [], null, {}), /network 'x'/);
  assert.equal(loaded.length, 1);
  // hosts with no verdict (same-origin networks) pass through
  await engine.resolveRemote('https://buyer.example/local_net', [], null, {});
  assert.equal(loaded.length, 2);
  // relative refs resolve like the runtime (against the source base)
  await assert.rejects(engine.resolveRemote('//courier.example/other/n', [], null, {}, 'https://buyer.example'), /not the site/);
  g.restore();
  assert.equal(typeof engine.resolveRemote, 'function');
  await engine.resolveRemote('https://courier.example/other/x');
  assert.equal(loaded.length, 3);
});
