// The read this supplier shares with other agent sites through its action bridge. The
// offer is public (the page shows it), so every site may read it ("*").
import { Offer } from "../js/offer.js";

class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(BridgeActions.offerAction());
  }

  static offerAction() {
    return {
      name: "get_offer",
      description: "Read this supplier's signed offer for 100% cacao paste: price per kg, currency, smallest and largest order in kg, lead time in days, delivery places, the key id that signed it and the page link. Changes nothing. Call it before answering about prices or limits.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: Offer.summary,
    };
  }
}

export const registerActions = BridgeActions.registerActions;
