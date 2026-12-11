// Reads this supplier's signed offer (offer.json, signed at build time with the same
// keys as the PQ Agent Card). Used by the page, the page's site action and the bridge.

const OFFER_URL = new URL("../offer.json", import.meta.url).href;
const PAGE_URL = new URL("../", import.meta.url).href;

export class Offer {
  /** The full signed offer document, including its proof. */
  static async readSigned() {
    const response = await fetch(OFFER_URL, { credentials: "omit", cache: "no-store" });
    if (!response.ok) {
      throw new Error(`offer.json answered HTTP ${response.status}`);
    }
    return response.json();
  }

  /**
   * The offer as an agent needs it: the values, who signed it and where to check it.
   * Signatures are left out (several KB of base64); the offer_url has them.
   */
  static async summary() {
    const offer = await Offer.readSigned();
    return {
      supplier: offer.supplier,
      product: offer.product,
      unit: offer.unit,
      unit_price: offer.unit_price,
      currency: offer.currency,
      min_qty: offer.min_qty,
      max_qty: offer.max_qty,
      lead_time_days: offer.lead_time_days,
      ships_to: offer.ships_to,
      signed_by_kid: offer.proof ? offer.proof.kid : null,
      signature_alg: offer.proof ? offer.proof.alg : null,
      valid_until: offer.proof ? offer.proof.expires : null,
      offer_url: OFFER_URL,
      page: PAGE_URL,
      note: offer.note,
    };
  }
}
