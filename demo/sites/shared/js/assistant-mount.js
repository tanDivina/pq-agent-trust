// Mounts the reference runtime's assistant in the page. Based on the agentify-website
// skill's templates/site.js (Apache-2.0), trimmed: the demo sites have no irreversible
// actions, so every confirmation uses the runtime's own dialog.

export class AssistantMount {
  /**
   * Boot the runtime and report the result in the status line.
   *
   * :param options: greeting (first chat message) and afterBoot(engine), which runs once
   *   the runtime is up, for example to wrap engine.onConsent.
   * :return: The runtime engine, or null when boot failed.
   */
  static async start({ greeting, afterBoot } = {}) {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("../", import.meta.url).href;
    try {
      const { boot } = await import("../runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;
      if (typeof afterBoot === "function") {
        await afterBoot(booted.engine);
      }
      const needsKey = !booted.engine.mockLLM
        && !booted.engine.publisherFundedLLM
        && (!booted.engine.byokKey || booted.engine.byokKey === "demo");
      status.textContent = needsKey
        ? "The assistant needs your own AI provider key. Add it in AI model settings below. The trust demo above works without one."
        : "Assistant connected to this page.";
      if (!needsKey && greeting) {
        const first = document.querySelector("#ns-msgs .ns-msg.bot");
        if (first) first.textContent = greeting;
      }
      return booted.engine;
    } catch (error) {
      // The page keeps working without the assistant.
      status.textContent = "The assistant could not load. The rest of the page still works.";
      console.error("Assistant startup failed", error);
      return null;
    }
  }

  /**
   * Show the runtime's consent card, focus it for keyboard and screen reader users, and
   * return its answer unchanged.
   */
  static async consent(info) {
    const answer = AssistantMount.defaultConsent(info);
    const cards = document.querySelectorAll("#ns-msgs .ns-consent");
    const card = cards[cards.length - 1];
    const title = card ? card.querySelector(".ns-consent-title") : null;
    if (title) {
      card.setAttribute("role", "group");
      card.setAttribute("aria-label", title.textContent);
      const active = document.activeElement;
      if (!active || active === document.body || active.closest("#agent-app")) {
        title.tabIndex = -1;
        title.focus();
      }
    }
    const decision = await answer;
    if (document.activeElement === document.body || document.activeElement === null) {
      document.querySelector("#ns-input")?.focus();
    }
    return decision;
  }
}
