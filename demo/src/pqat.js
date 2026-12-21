// Browser entry, bundled to js/pqat.js on every demo site. One module instance per page,
// so the demo panel, the assistant's consent guard and the site actions share one trace
// and one trust log.

import { Trace, TrustLog } from "./trace.js";
// Registers <pq-agent-badge> from packages/web (the drop-in component other sites embed).
import "@pq-agent-trust/web";

export { verifyCard } from "@pq-agent-trust/core";
export { verifyPeer, fetchReadiness, discoverCardUrls, sha256Hex, schemeFor, DEFAULT_POLICY, CARD_PATH } from "./verify-peer.js";
export { guardConsent } from "./guard-consent.js";
export { runScriptedDemo, SupplierAgent } from "./agents.js";
export { Trace, TrustLog } from "./trace.js";
export { mark, el, renderPill, renderVerdict, mountTrace, verdictState } from "./ui.js";
export * as makeCard from "./make-card.js";
export { boardEntry, boardSummary, plainLine, findInstructionLine, transportFacts, transportHeadline } from "./board.js";

export const trace = new Trace();
export const trustLog = new TrustLog();

/** Site settings written by the build into js/pqat-config.json (checker URL and so on). */
let configPromise = null;
export function loadConfig() {
  if (!configPromise) {
    const url = new URL("./pqat-config.json", import.meta.url).href;
    configPromise = fetch(url, { credentials: "omit" })
      .then((r) => (r.ok ? r.json() : {}))
      .catch(() => ({}));
  }
  return configPromise;
}

/** Policy the visitor picked on the demo page (shared with the consent guard). */
const policyState = { require: "pq-hybrid" };
export function getVisitorPolicy() {
  return { ...policyState };
}
export function setVisitorPolicy(patch) {
  Object.assign(policyState, patch);
}
