// The scripted two-agent story, with no LLM: a Buyer agent (this site) asks supplier
// agents (other origins) for a quote on 100% cacao paste. Before it contacts a supplier
// it finds and verifies the supplier's PQ Agent Card; it refuses a tampered card and,
// under the default policy, a classical-only one.
//
// Where the code runs: everything runs in this browser tab, as on the open agentic web,
// where a caller runs a peer's network locally. The supplier agent below only uses the
// supplier's published, verified files. Its secret key stays offline, so its prices come
// from an offer it signed at build time, and the quote is that signed offer times the
// quantity. The buyer signs its request and its order draft with a key made in this tab.

import { generateKeys, signCard, verifyCard } from "@pq-agent-trust/core";
import { DEFAULT_POLICY, fetchPublic, verifyPeer } from "./verify-peer.js";

const SESSION_VALIDITY_MS = 10 * 60 * 1000;

function shortKid(kid) {
  return kid ? `${kid.slice(0, 10)}...` : "none";
}

function money(amount, currency) {
  return `${currency} ${Number(amount).toFixed(2)}`;
}

function randomNonce() {
  const bytes = new Uint8Array(12);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * The supplier side. It answers a signed quote request from the supplier's own signed
 * offer, and checks the buyer's signature first.
 */
export class SupplierAgent {
  constructor({ card, label, fetchImpl = globalThis.fetch, trace }) {
    this.card = card;
    this.label = label;
    this.fetchImpl = fetchImpl;
    this.trace = trace;
  }

  async handle(signedRequest, { now } = {}) {
    const actor = `${this.label} agent`;
    const check = verifyCard(signedRequest, { now, requireHybrid: true, expectedType: "pq-agent-quote-request/v1" });
    if (!check.valid) {
      this.trace.add({ actor, status: "bad", title: "Rejected the quote request: its signature does not verify." });
      return { ok: false, reason: "Request signature does not verify." };
    }
    this.trace.add({
      actor,
      status: "ok",
      title: "Verified the buyer's signed quote request",
      detail: `Hybrid signature by session key ${shortKid(check.kid)} (Ed25519 + ML-DSA-65).`,
    });
    const offerRef = Array.isArray(this.card.offers) ? this.card.offers[0] : null;
    if (!offerRef || typeof offerRef.url !== "string") {
      return { ok: false, reason: "This supplier publishes no offer." };
    }
    const got = await fetchPublic(offerRef.url, { fetchImpl: this.fetchImpl });
    if (!got.ok) return { ok: false, reason: `Offer not available (HTTP ${got.status}).` };
    const offer = JSON.parse(got.text);
    const qty = signedRequest.quantity;
    if (qty < offer.min_qty || qty > offer.max_qty) {
      return { ok: false, reason: `Orders must be ${offer.min_qty} to ${offer.max_qty} ${offer.unit}.` };
    }
    const total = Math.round(qty * offer.unit_price * 100) / 100;
    this.trace.add({
      actor,
      status: "info",
      title: `Quoted ${qty} ${offer.unit} at ${money(offer.unit_price, offer.currency)} per ${offer.unit}`,
      detail: "Price taken from the supplier's signed offer.",
    });
    return {
      ok: true,
      quote: { in_reply_to: signedRequest.nonce, quantity: qty, unit_price: offer.unit_price, total, currency: offer.currency },
      offer,
    };
  }
}

/**
 * The buyer side, driven step by step so the trace reads like a story.
 *
 * @returns {Promise<{ quotes: object[], chosen: object|null, order: object|null, verdicts: object[] }>}
 */
export async function runScriptedDemo({
  siteBase,
  trace,
  trustLog,
  policyOverride,
  quantity = 12,
  now,
  fetchImpl = globalThis.fetch,
  checker,
} = {}) {
  const actor = "Buyer agent";
  const manifestUrl = new URL("agent-manifest.json", siteBase).href;
  const got = await fetchPublic(manifestUrl, { fetchImpl });
  const manifest = JSON.parse(got.text);
  const pq = manifest.pq_trust || {};
  const policy = { ...DEFAULT_POLICY, ...(pq.policy || {}), ...(policyOverride || {}) };
  const peers = Object.entries(pq.peers || {});
  trace.add({
    actor,
    status: "info",
    title: `Read this site's manifest: ${peers.length} supplier${peers.length === 1 ? "" : "s"} listed`,
    detail: `Policy: require ${policy.require}, missing card: ${policy.on_missing_card}.`,
  });

  const t0 = Date.now();
  const sessionKeys = generateKeys();
  const keygenMs = Date.now() - t0;
  const request = signCard(
    {
      type: "pq-agent-quote-request/v1",
      buyer: manifest.brand || "Buyer",
      product: "100% cacao paste",
      unit: "kg",
      quantity,
      deliver_to: "Cayo Lumen",
      nonce: randomNonce(),
    },
    sessionKeys,
    { expiresAt: Date.now() + SESSION_VALIDITY_MS },
  );
  trace.add({
    actor,
    status: "info",
    title: "Made a session key in this tab and signed the quote request",
    detail: `Key pair made in ${keygenMs} ms. ML-DSA-65 public key ${sessionKeys.mldsa65.publicKey.length} bytes; the request carries an Ed25519 and an ML-DSA-65 signature.`,
    data: { type: request.type, quantity: request.quantity, kid: request.keys.kid },
  });

  const verdicts = [];
  const quotes = [];
  for (const [host, entry] of peers) {
    const label = entry.label || host;
    const networkName = Array.isArray(entry.networks) ? entry.networks[0] : undefined;
    trace.add({ actor, status: "info", title: `Looking up ${label}`, detail: `Peer ${host}, network ${networkName || "any"}. Card: ${entry.card || "well-known path"}.` });
    const verdict = await verifyPeer({
      host,
      cardUrl: entry.card,
      networkName,
      policy,
      pinnedKids: entry.kids || [],
      now,
      checker,
      fetchImpl,
      onStep: (check) =>
        trace.add({ actor: "Verifier", status: check.ok ? "ok" : "bad", title: `${check.name}: ${check.ok ? "pass" : "fail"}`, detail: check.detail || "" }),
    });
    verdicts.push({ host, label, verdict });
    if (trustLog) {
      trustLog.record({ source: "scripted demo", peer: label, host, decision: verdict.decision, level: verdict.level, reason: verdict.reason, kid: verdict.kid || null });
    }
    const status = verdict.decision === "allow" ? "ok" : verdict.decision === "warn" ? "warn" : "bad";
    trace.add({
      actor,
      status,
      title: `${verdict.decision === "allow" ? "Trusted" : verdict.decision === "warn" ? "Warned about" : "Refused"} ${label}`,
      detail: verdict.reason,
    });
    if (verdict.decision === "refuse") continue;

    const supplier = new SupplierAgent({ card: verdict.card, label, fetchImpl, trace });
    const answer = await supplier.handle(request, { now });
    if (!answer.ok) {
      trace.add({ actor, status: "warn", title: `${label} could not quote`, detail: answer.reason });
      continue;
    }
    // The buyer re-checks everything it was told.
    const offerCheck = verifyCard(answer.offer, {
      now,
      expectedType: "pq-agent-offer/v1",
      requireHybrid: policy.require === "pq-hybrid",
      trustedKids: verdict.kid ? [verdict.kid] : undefined,
    });
    const sameSupplier = answer.offer.supplier === verdict.card.id;
    const expected = Math.round(answer.quote.quantity * answer.offer.unit_price * 100) / 100;
    const sums = expected === answer.quote.total && answer.quote.in_reply_to === request.nonce;
    if (!offerCheck.valid || !sameSupplier || !sums) {
      trace.add({
        actor,
        status: "bad",
        title: `Discarded the quote from ${label}`,
        detail: !offerCheck.valid ? (offerCheck.checks.some((c) => c.name === "type" && !c.ok) ? "The document is not a signed offer (wrong type)." : "The offer is not signed by the key on the supplier's card.") : !sameSupplier ? "The offer names a different supplier." : "The total does not match the signed price.",
      });
      continue;
    }
    trace.add({
      actor,
      status: verdict.decision === "allow" ? "ok" : "warn",
      title: `Accepted the quote from ${label}: ${money(answer.quote.total, answer.quote.currency)}`,
      detail: `Offer signed by the card's key ${shortKid(verdict.kid)} (${offerCheck.level}); total re-computed by the buyer.`,
    });
    quotes.push({ host, label, level: verdict.level, decision: verdict.decision, ...answer.quote, offer: answer.offer });
  }

  // Prefer verified post-quantum suppliers, then the lowest total.
  const ranked = [...quotes].sort((a, b) => (a.decision === b.decision ? a.total - b.total : a.decision === "allow" ? -1 : 1));
  const chosen = ranked[0] || null;
  let order = null;
  if (chosen) {
    order = signCard(
      {
        type: "pq-agent-order-draft/v1",
        supplier: chosen.offer.supplier,
        product: chosen.offer.product,
        quantity: chosen.quantity,
        unit_price: chosen.unit_price,
        total: chosen.total,
        currency: chosen.currency,
        in_reply_to: request.nonce,
        status: "draft, not sent (demo)",
      },
      sessionKeys,
      { expiresAt: Date.now() + SESSION_VALIDITY_MS },
    );
    trace.add({
      actor,
      status: chosen.decision === "allow" ? "ok" : "warn",
      title: `Chose ${chosen.label}: ${money(chosen.total, chosen.currency)} for ${chosen.quantity} kg`,
      detail: "Signed an order draft with the session key. Nothing is sent or charged: this is a demo.",
    });
  } else {
    trace.add({ actor, status: "bad", title: "No supplier passed verification", detail: "The buyer will not order from an unverified agent." });
  }
  return { quotes, chosen, order, verdicts, request };
}
