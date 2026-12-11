// Supplier page: show the signed offer and check this site's own card in the browser.
import { verifyPeer, renderVerdict, el, loadConfig } from "./pqat.js";
import { Offer } from "./offer.js";

async function showOffer() {
  const facts = document.querySelector("#offer-facts");
  try {
    const offer = await Offer.summary();
    const rows = [
      ["Product", offer.product],
      ["Price", `${offer.currency} ${Number(offer.unit_price).toFixed(2)} per ${offer.unit}`],
      ["Order size", `${offer.min_qty} to ${offer.max_qty} ${offer.unit}`],
      ["Lead time", `${offer.lead_time_days} day${offer.lead_time_days === 1 ? "" : "s"}`],
      ["Delivers to", (offer.ships_to || []).join(", ")],
      ["Signed with", offer.signature_alg],
      ["Valid until", offer.valid_until],
    ];
    facts.replaceChildren(...rows.flatMap(([term, value]) => [el("dt", { text: term }), el("dd", { text: value })]));
  } catch (error) {
    facts.replaceChildren(el("dt", { text: "Status" }), el("dd", { text: `The offer could not be loaded: ${error.message}` }));
  }
}

async function showOwnCard() {
  const box = document.querySelector("#own-card");
  const base = new URL("../", import.meta.url);
  const manifest = await fetch(new URL("agent-manifest.json", base), { credentials: "omit" }).then((r) => r.json());
  const network = manifest.networks[0].name;
  // The key the buyer directory pinned for this host at build time (js/pqat-config.json).
  // A host that re-signs its card with another key shows as refused, not verified.
  const pins = ((await loadConfig()).pins || {})[base.host] || [];
  if (window.customElements && customElements.get("pq-agent-badge")) {
    // The same drop-in badge any site can embed (packages/web).
    const badge = document.createElement("pq-agent-badge");
    badge.setAttribute("src", new URL(".well-known/pq-agent-card.json", base).href);
    badge.setAttribute("origin", base.origin);
    badge.setAttribute("network", network);
    badge.setAttribute("require", "pq-hybrid");
    if (pins.length) badge.setAttribute("kids", pins.join(" "));
    else badge.setAttribute("tofu", "");
    badge.setAttribute("open", "");
    box.replaceChildren(badge);
    return;
  }
  const verdict = await verifyPeer({ host: base.host, siteBase: base.href, networkName: network, pinnedKids: pins });
  box.replaceChildren(renderVerdict(verdict, { host: base.host }));
}

showOffer();
showOwnCard().catch((error) => {
  document.querySelector("#own-card").textContent = `Could not check the card: ${error.message}`;
});
