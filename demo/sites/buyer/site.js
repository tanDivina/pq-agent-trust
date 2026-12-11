// Mounts the buying assistant and puts the PQ trust check in front of every supplier
// call: the runtime's consent card first, then verifyPeer, then the runtime loads the
// supplier's network only if the card verified.
import { AssistantMount } from "./js/assistant-mount.js";
import { guardConsent, getVisitorPolicy, loadConfig, renderVerdict, trace, trustLog, el } from "./js/pqat.js";

/** Show the verdict in the chat, under the consent card the visitor just answered. */
function showVerdictInChat(info, verdict) {
  const msgs = document.querySelector("#ns-msgs");
  if (!msgs) return;
  const wrap = el("div", { class: "ns-msg bot pq-chat-verdict" });
  wrap.append(renderVerdict(verdict, { title: info.peerLabel || info.peerOrigin, host: info.peerOrigin }));
  if (verdict.decision === "refuse") {
    wrap.append(el("p", { class: "small muted", text: "The assistant only hears \"The user declined\"; the real reason is shown here and in the trust log." }));
  }
  msgs.append(wrap);
  msgs.scrollTop = msgs.scrollHeight;
}

if (typeof window !== "undefined") {
  await AssistantMount.start({
    greeting: "I can ask our three cacao suppliers for a delivery quote. Each one is checked with a post-quantum signed agent card before I contact it.",
    afterBoot: async (engine) => {
      const config = await loadConfig();
      const manifest = await fetch(new URL("agent-manifest.json", import.meta.url), { credentials: "omit" }).then((r) => r.json());
      guardConsent(engine, {
        policy: manifest.pq_trust.policy,
        peers: manifest.pq_trust.peers,
        checker: config.checkerInGuard ? config.checker : undefined,
        getPolicy: getVisitorPolicy,
        trace,
        trustLog,
        onVerdict: showVerdictInChat,
      });
    },
  });
}
