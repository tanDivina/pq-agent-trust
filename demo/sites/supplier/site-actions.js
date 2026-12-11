// Registers this supplier site's one operation with the agent runtime: read the signed
// offer. agent-manifest.json lists it under actions.agentTools, so it becomes
// website_get_offer.
import { Offer } from "./js/offer.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.offerAction());
  }

  static offerAction() {
    return {
      name: "get_offer",
      description: "Read this supplier's signed offer for 100% cacao paste: price per kg, currency, smallest and largest order in kg, lead time in days, delivery places, the key id that signed it and the page link. Changes nothing. Call it before answering about prices or limits.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: Offer.summary,
    };
  }
}

export const registerActions = SiteActions.registerActions;
