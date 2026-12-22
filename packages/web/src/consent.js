// guardConsent: wrap the reference runtime's engine.onConsent (docs/ARCHITECTURE.md 4.2).
//
// The runtime calls engine.onConsent(info) BEFORE it contacts a third-party peer, with
// info = { kind: "network"|"mcp", phase?, peerLabel, peerOrigin (host only), requestText, est }
// and expects "allow" | "always" | "decline". We keep the site's own consent card (the
// previous handler), and only after the visitor allows do we fetch and verify the peer card,
// so "consent before contact" still holds.
//
// The consent info only names the host, so the guard also wraps engine.resolveRemote (when
// the engine has one): the folder and network the runtime is about to load must be the ones
// the verified card covers (card.site.base and the hash-checked network names). Anything
// else on that host, such as https://host/other/agent-manifest.json or an unlisted network,
// throws before it is fetched, and the runtime shows the error.

import { verifyPeer, normalizePolicy } from './verify.js';

/** Same resolution as the reference runtime's RemoteRegistry.peerOf (remote.js). */
export function peerOf(ref, base) {
  const target = new URL(ref, `${String(base).replace(/\/$/, '')}/`);
  const folder = new URL('./', target).href.replace(/\/$/, '');
  let name = target.pathname.split('/').filter(Boolean).pop();
  if (name !== undefined) {
    try { name = decodeURIComponent(name); } catch { /* keep as is, like the runtime */ }
  }
  return { folder, name, host: target.host };
}

/**
 * @param engine  reference runtime engine (anything with an onConsent property)
 * @param config  { policy, peers, checker, onVerdict, fetch, now, pinStore } or the manifest's
 *                pq_trust block. A bare policy object ({ require, on_missing_card, ... }) is also accepted.
 * @returns { restore(), verdicts, bindings }  restore() puts the previous handlers back.
 */
export function guardConsent(engine, config = {}) {
  if (!engine || typeof engine !== 'object') throw new TypeError('guardConsent needs the runtime engine');
  const cfg = config && (config.policy || config.peers || config.onVerdict || config.checker || config.verify || config.pinStore) ? config : { policy: config };
  const policy = normalizePolicy(cfg.policy);
  const peers = cfg.peers && typeof cfg.peers === 'object' ? cfg.peers : {};
  const previous = engine.onConsent;
  const verdicts = [];
  const verify = cfg.verify || verifyPeer;
  // host -> { siteBase, networks: string[]|null } | { unbound: true } from the last non-refused verdict.
  const bindings = new Map();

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
        minCreated: peer?.min_created,
        networks: peer?.networks,
        policy,
        checker: cfg.checker,
        fetch: cfg.fetch,
        now: cfg.now,
        pinStore: cfg.pinStore,
      });
    } catch (e) {
      // verifyPeer never throws, but a custom verify might: fail closed.
      verdict = { decision: 'refuse', level: 'invalid', reason: `Verification failed (${e?.message || e}).`, checks: [], host };
    }
    report(info, verdict);
    if (verdict.decision === 'refuse') {
      bindings.delete(host);
      return 'decline';
    }
    if (info?.kind !== 'mcp') {
      const b = verdict.binding;
      bindings.set(host, b && typeof b.siteBase === 'string' ? { siteBase: b.siteBase, networks: Array.isArray(b.networks) ? b.networks : null } : { unbound: true });
    }
    if (decision === 'always' && policy.reverify === 'every-call') return 'allow';
    // A warn verdict never earns a remembered "always": re-check next time.
    if (decision === 'always' && verdict.decision !== 'allow') return 'allow';
    return decision;
  };

  engine.onConsent = guarded;

  // Bind the verdict to what the runtime actually loads.
  const hadOwnResolve = Object.prototype.hasOwnProperty.call(engine, 'resolveRemote');
  const previousResolve = engine.resolveRemote;
  let guardedResolve = null;
  if (typeof previousResolve === 'function') {
    guardedResolve = function pqGuardedResolveRemote(ref, chain, parentSpan, sourceManifest, sourceBase) {
      const base = sourceBase ?? engine.top?.base;
      let peer = null;
      try { peer = base ? peerOf(ref, base) : null; } catch { peer = null; }
      const rec = peer ? bindings.get(peer.host.toLowerCase()) : null;
      if (rec && !rec.unbound) {
        const folderOk = `${peer.folder}/` === rec.siteBase;
        const netOk = rec.networks === null ? true : rec.networks.includes(peer.name);
        if (!folderOk || !netOk) {
          const err = new Error(!folderOk
            ? `PQ Agent Trust: ${peer.folder}/ is not the site the verified card for ${peer.host} covers (${rec.siteBase}); refusing to load it.`
            : `PQ Agent Trust: network '${peer.name}' on ${peer.host} is not covered by its verified card; refusing to load it.`);
          err.code = 'PQ_TRUST_UNBOUND';
          return Promise.reject(err);
        }
      }
      return previousResolve.call(engine, ref, chain, parentSpan, sourceManifest, sourceBase);
    };
    engine.resolveRemote = guardedResolve;
  }

  return {
    verdicts,
    bindings,
    restore() {
      if (engine.onConsent === guarded) engine.onConsent = previous;
      if (guardedResolve && engine.resolveRemote === guardedResolve) {
        if (hadOwnResolve) engine.resolveRemote = previousResolve;
        else delete engine.resolveRemote;
      }
    },
  };
}
