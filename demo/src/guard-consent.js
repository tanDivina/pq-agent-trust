// Wraps the reference runtime's consent hook (engine.onConsent) with guardConsent from
// @pq-agent-trust/web, so a peer network is only contacted after its PQ Agent Card
// verifies. The runtime itself is not changed. This file only adds the demo's trace,
// trust log and the visitor-picked policy (getPolicy) on top.
//
// Order of events for each third-party call (docs/ARCHITECTURE.md 4.2):
//   1. the runtime's own consent card (visitor decides; nothing is fetched before that)
//   2. on allow: verifyPeer for that host (card, signatures, pins, file hashes)
//   3. refuse  -> return "decline": the runtime never loads the peer's network
//      allow   -> return "allow" ("always" is downgraded when policy.reverify is every-call)
//
// Returns restore() (the demo's earlier contract); the web handle is on restore.handle.

import { guardConsent as webGuardConsent } from "@pq-agent-trust/web/consent";
import { DEFAULT_POLICY, verifyPeer } from "./verify-peer.js";

export function guardConsent(engine, { policy, peers = {}, checker, trace, trustLog, onVerdict, getPolicy, fetchImpl } = {}) {
  const basePolicy = { ...DEFAULT_POLICY, ...(policy || {}) };
  const labelFor = (host, info) => (peers[host] && peers[host].label) || (info && info.peerLabel) || host;

  const handle = webGuardConsent(engine, {
    policy: basePolicy,
    peers,
    checker,
    // Runs only after the visitor allowed the call in the runtime's consent card.
    verify: async (opts) => {
      const active = { ...basePolicy, ...(typeof getPolicy === "function" ? getPolicy() : {}) };
      const label = labelFor(opts.host);
      if (trace) trace.add({ actor: "Consent guard", status: "info", title: `Visitor allowed ${label}; verifying before contact`, detail: `Peer ${opts.host}.` });
      return verifyPeer({
        host: opts.host,
        cardUrl: opts.cardUrl,
        networkName: Array.isArray(opts.networks) ? opts.networks[0] : opts.networks,
        pinnedKids: opts.kids || [],
        policy: active,
        checker: opts.checker,
        fetchImpl: fetchImpl || globalThis.fetch,
        onStep: trace
          ? (check) => trace.add({ actor: "Verifier", status: check.ok ? "ok" : "bad", title: `${check.name}: ${check.ok ? "pass" : "fail"}`, detail: check.detail || "" })
          : undefined,
      });
    },
    onVerdict: (info, verdict) => {
      const host = info && info.peerOrigin;
      const label = labelFor(host, info);
      if (trustLog) {
        trustLog.record({ source: "assistant", peer: label, host, decision: verdict.decision, level: verdict.level, reason: verdict.reason, kid: verdict.kid || null });
      }
      if (trace) {
        trace.add({
          actor: "Consent guard",
          status: verdict.decision === "allow" ? "ok" : verdict.decision === "warn" ? "warn" : "bad",
          title: `${verdict.decision === "refuse" ? "Declined" : "Allowed"} ${label}`,
          detail: verdict.reason,
        });
      }
      if (typeof onVerdict === "function") {
        try {
          onVerdict(info, verdict);
        } catch (error) {
          console.error("onVerdict failed", error);
        }
      }
    },
  });
  const restore = () => handle.restore();
  restore.handle = handle;
  return restore;
}
