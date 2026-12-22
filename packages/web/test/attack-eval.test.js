// Regression gate over eval/attack-eval.mjs: every attack refused by the check it targets,
// no honest site stopped, and the published counts unchanged.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeys, signCard } from '@pq-agent-trust/core';
import { runEval } from '../../../eval/attack-eval.mjs';
import { verifyPeer } from '../src/verify.js';
import { makeSite, mockFetch, json } from './helpers.js';

test('attack evaluation: every attack is refused by the check it targets, every honest site is allowed', async () => {
  const r = await runEval();
  assert.deepEqual(r.attacks.filter((x) => x.decision !== 'refuse' || x.decidedBy !== x.expect).map((x) => `${x.name}: ${x.decidedBy}`), []);
  assert.deepEqual(r.honest.filter((x) => x.decision !== 'allow').map((x) => x.name), []);
  assert.deepEqual(r.limits.filter((x) => x.decision !== 'allow').map((x) => x.name), [], 'a documented limit is now stopped: update eval/README.md');
  assert.deepEqual([r.summary.attacks, r.summary.honest, r.summary.checksUsed], [41, 16, 21], 'published counts changed: update eval/README.md and every place that quotes them');
  assert.deepEqual(r.summary.ed25519Broken, { cases: 5, acceptedWithoutMlDsa: 5, accepted: 0 });
});

test('a card that leaves agent files uncovered only earns a warning', async () => {
  const keys = generateKeys();
  const s = makeSite({ keys });
  const { proof, keys: _k, networks, ...body } = structuredClone(s.card);
  const url = 'https://courier.example/.well-known/pq-agent-card.json';
  const verify = () => verifyPeer({ host: s.host, kids: [s.card.keys.kid], fetch: mockFetch(s.files) });
  s.files.set(url, json(signCard(body, keys)));
  assert.equal((await verify()).decision, 'warn', 'manifest lists a network the card does not');
  delete body.site.manifest; delete body.site.manifest_sha256;
  s.files.set(url, json(signCard(body, keys)));
  assert.equal((await verify()).decision, 'warn', 'identity-only card');
});

test('an explicit :443 is the same host', async () => {
  const s = makeSite();
  assert.equal((await verifyPeer({ host: `${s.host}:443`, kids: [s.card.keys.kid], fetch: mockFetch(s.files) })).decision, 'allow');
});
