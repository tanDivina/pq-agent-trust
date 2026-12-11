// guardConsent: wrap the reference runtime's engine.onConsent (docs/ARCHITECTURE.md 4.2).
//
// The runtime calls engine.onConsent(info) BEFORE it contacts a third-party peer, with
// info = { kind: "network"|"mcp", phase?, peerLabel, peerOrigin (host only), requestText, est }
// and expects "allow" | "always" | "decline". We keep the site's own consent card (the
// previous handler), and only after the visitor allows do we fetch and verify the peer card,
// so "consent before contact" still holds.

import { verifyPeer, normalizePolicy } from './verify.js';

/**
 * @param engine  reference runtime engine (anything with an onConsent property)
 * @param config  { policy, peers, checker, onVerdict, fetch, now } or the manifest's pq_trust block.
 *                A bare policy object ({ require, on_missing_card, ... }) is also accepted.
 * @returns { restore(), verdicts }  restore() puts the previous handler back.
 */
export function guardConsent(engine, config = {}) {
  if (!engine || typeof engine !== 'object') throw new TypeError('guardConsent needs the runtime engine');
  const cfg = config && (config.policy || config.peers || config.onVerdict || config.checker) ? config : { policy: config };
  const policy = normalizePolicy(cfg.policy);
  const peers = cfg.peers && typeof cfg.peers === 'object' ? cfg.peers : {};
  const previous = engine.onConsent;
  const verdicts = [];
  const verify = cfg.verify || verifyPeer;

  const report = (info, verdict) => {
    verdicts.push({ info, verdict });
    try { cfg.onVerdict?.(info, verdict); } catch (e) { console.error('pq-agent-trust onVerdict hook failed', e); }
  };

  const guarded = async function pqGuardedConsent(info) {
    const host = String(info?.peerOrigin || '').toLowerCase();
    const peer = peers[host] || null;
    const ask = () => (typeof previous === 'function' ? previous.call(engine, info) : 'allow');

    // MCP servers pass through unless the site pinned them as PQ peers.
    if (info?.kind === 'mcp' && !peer) return ask();

    const decision = (await ask()) || 'allow';
    if (decision === 'decline') return 'decline';

    let verdict;
    try {
      verdict = await verify({
        host,
        cardUrl: peer?.card,
        kids: peer?.kids,
        networks: peer?.networks,
        policy,
        checker: cfg.checker,
        fetch: cfg.fetch,
        now: cfg.now,
      });
    } catch (e) {
      // verifyPeer never throws, but a custom verify might: fail closed.
      verdict = { decision: 'refuse', level: 'invalid', reason: `Verification failed (${e?.message || e}).`, checks: [], host };
    }
    report(info, verdict);
    if (verdict.decision === 'refuse') return 'decline';
    if (decision === 'always' && policy.reverify === 'every-call') return 'allow';
    // A warn verdict never earns a remembered "always": re-check next time.
    if (decision === 'always' && verdict.decision !== 'allow') return 'allow';
    return decision;
  };

  engine.onConsent = guarded;
  return {
    verdicts,
    restore() {
      if (engine.onConsent === guarded) engine.onConsent = previous;
    },
  };
}
