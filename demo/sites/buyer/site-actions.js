// Registers the chocolate maker's operations with the agent runtime. Only names in
// agent-manifest.json actions.agentTools become website_* tools.
import { Workshop } from "./js/workshop.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.orderBriefAction());
    actions.register(SiteActions.trustLogAction());
  }

  static orderBriefAction() {
    return {
      name: "get_order_brief",
      description: "Read what the chocolate maker buys (product, unit, smallest and largest quantity, delivery place), its supplier trust policy, and each supplier's name, network and page link. Changes nothing. Call it before asking suppliers for quotes.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: Workshop.orderBrief,
    };
  }

  static trustLogAction() {
    return {
      name: "get_trust_log",
      description: "Read the trust checks behind your own supplier calls: for each supplier you called, the latest decision (allow, warn or refuse), the level (pq-hybrid, classical-only, invalid or missing), the reason and the time. Changes nothing. Call it to explain why a supplier was trusted or refused.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: Workshop.trustLog,
    };
  }
}

export const registerActions = SiteActions.registerActions;
