// The chocolate maker's page object: what it buys and from whom. The page, the site actions and
// the scripted demo all read it here, so the rules live in one place.
import { trustLog } from "./pqat.js";

const SITE_BASE = new URL("../", import.meta.url).href;

export class Workshop {
  static PRODUCT = "100% cacao paste";
  static UNIT = "kg";
  static MIN_QTY = 1;
  static MAX_QTY = 40;
  static DELIVER_TO = "Cayo Lumen";

  static manifestPromise = null;

  static manifest() {
    if (!Workshop.manifestPromise) {
      Workshop.manifestPromise = fetch(new URL("agent-manifest.json", SITE_BASE), { credentials: "omit" }).then((r) => r.json());
    }
    return Workshop.manifestPromise;
  }

  /** The suppliers this site may ask, with their page links. */
  static async suppliers() {
    const manifest = await Workshop.manifest();
    const peers = (manifest.pq_trust && manifest.pq_trust.peers) || {};
    return Object.entries(peers).map(([host, entry]) => ({
      name: entry.label || host,
      host,
      network: Array.isArray(entry.networks) ? entry.networks[0] : null,
      link: new URL("./", entry.card || `https://${host}/`).origin + "/",
      pinned_kids: entry.kids || [],
    }));
  }

  /** What the buying assistant needs before it asks for quotes. */
  static async orderBrief() {
    const manifest = await Workshop.manifest();
    return {
      product: Workshop.PRODUCT,
      unit: Workshop.UNIT,
      min_qty: Workshop.MIN_QTY,
      max_qty: Workshop.MAX_QTY,
      deliver_to: Workshop.DELIVER_TO,
      trust_policy: manifest.pq_trust ? manifest.pq_trust.policy : null,
      suppliers: await Workshop.suppliers(),
      note: "Each supplier is contacted only after the visitor allows it and its PQ Agent Card verifies. Quotes come from the suppliers' signed offers.",
    };
  }

  /**
   * The checks the assistant itself ran, latest per supplier. The page's own checks (the
   * verdict board and the scripted demo) are left out, so the assistant explains the
   * check behind its own call, not an unrelated one from page load.
   */
  static trustLog() {
    const latest = new Map();
    for (const item of trustLog.toJSON()) {
      if (item.source === "assistant") latest.set(item.host || item.peer, item);
    }
    const entries = [...latest.values()];
    return { count: entries.length, entries };
  }
}
