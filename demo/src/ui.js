// DOM helpers shared by the demo pages: custom SVG marks, verdict badges, the trace panel.
// All text from cards and peers goes in through textContent, never as HTML.
//
// Verdicts come from @pq-agent-trust/web (via src/verify-peer.js). The supplier pages use
// <pq-agent-badge> itself; the buyer pages keep this richer inline rendering for the trace.

const SVG_NS = "http://www.w3.org/2000/svg";

// Custom marks, drawn for this project. A hexagon frame for every state, with a lattice
// (two layers, for hybrid), a single ring (classical), a bar (refused) or a gap (missing).
const MARKS = {
  verified: [
    ["path", { d: "M12 2.5 20.5 7.3v9.4L12 21.5 3.5 16.7V7.3Z", fill: "none", "stroke-width": "1.8" }],
    ["path", { d: "M12 6.8 16.6 9.4v5.2L12 17.2l-4.6-2.6V9.4Z", fill: "none", "stroke-width": "1.4" }],
    ["path", { d: "m9.3 12.1 1.9 1.9 3.6-3.8", fill: "none", "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round" }],
  ],
  classical: [
    ["path", { d: "M12 2.5 20.5 7.3v9.4L12 21.5 3.5 16.7V7.3Z", fill: "none", "stroke-width": "1.8" }],
    ["circle", { cx: "12", cy: "12", r: "3.2", fill: "none", "stroke-width": "1.8" }],
  ],
  refused: [
    ["path", { d: "M12 2.5 20.5 7.3v9.4L12 21.5 3.5 16.7V7.3Z", fill: "none", "stroke-width": "1.8" }],
    ["path", { d: "M8.2 15.8 15.8 8.2", fill: "none", "stroke-width": "2", "stroke-linecap": "round" }],
  ],
  missing: [
    ["path", { d: "M12 2.5 20.5 7.3v9.4L12 21.5 3.5 16.7V7.3Z", fill: "none", "stroke-width": "1.8", "stroke-dasharray": "2.6 2.4" }],
  ],
  info: [
    ["circle", { cx: "12", cy: "12", r: "3", fill: "currentColor", stroke: "none" }],
  ],
};

export function mark(name, size = 20) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("stroke", "currentColor");
  svg.classList.add("mark", `mark-${name}`);
  for (const [tag, attrs] of MARKS[name] || MARKS.info) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, value);
    svg.append(el);
  }
  return svg;
}

export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else node.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

/** Map a verdict to a state name, a mark and a short label (text, never colour alone). */
export function verdictState(verdict) {
  if (!verdict) return { state: "loading", mark: "info", label: "Checking" };
  if (verdict.decision === "allow") return { state: "verified", mark: "verified", label: "Verified post-quantum" };
  if (verdict.level === "unreachable") return { state: "missing", mark: "missing", label: "Unreachable, refused" };
  if (verdict.level === "missing") return { state: "missing", mark: "missing", label: verdict.decision === "warn" ? "No card (warning)" : "No card, refused" };
  if (verdict.decision === "warn" && verdict.level === "pq-hybrid") return { state: "classical", mark: "classical", label: "Signature valid, key not pinned (warning)" };
  if (verdict.decision === "warn") return { state: "classical", mark: "classical", label: "Classical only (warning)" };
  if (verdict.level === "classical-only") return { state: "refused", mark: "refused", label: "Refused: classical only" };
  if ((verdict.checks || []).some((c) => c.name === "trusted-kid" && !c.ok)) return { state: "refused", mark: "refused", label: "Refused: key not pinned" };
  return { state: "refused", mark: "refused", label: "Refused: does not verify" };
}

/** A compact verdict pill. */
export function renderPill(verdict) {
  const s = verdictState(verdict);
  return el("span", { class: `pill pill-${s.state}`, role: "status" }, mark(s.mark, 16), el("span", { text: s.label }));
}

/** An expanded verdict card: name, host, kid, expiry, one row per check, card JSON. */
export function renderVerdict(verdict, { title, host } = {}) {
  const s = verdictState(verdict);
  const card = verdict && verdict.card;
  const box = el("article", { class: `verdict verdict-${s.state}`, "aria-live": "polite" });
  box.append(
    el("header", { class: "verdict-head" },
      mark(s.mark, 28),
      el("div", {},
        el("h3", { text: title || (card && card.name) || host || "Peer" }),
        el("p", { class: "verdict-label", text: s.label }))),
  );
  if (verdict && verdict.reason) box.append(el("p", { class: "verdict-reason", text: verdict.reason }));
  const facts = el("dl", { class: "facts" });
  const add = (term, value) => {
    if (!value) return;
    facts.append(el("dt", { text: term }), el("dd", { text: value }));
  };
  add("Host", host);
  add("Key id", verdict && verdict.kid ? `${verdict.kid.slice(0, 16)}...` : "");
  add("Algorithm", card && card.proof ? card.proof.alg : "");
  add("Expires", card && card.proof ? card.proof.expires : "");
  if (facts.childElementCount) box.append(facts);
  if (verdict && verdict.checks && verdict.checks.length) {
    const list = el("ul", { class: "checks" });
    for (const check of verdict.checks) {
      list.append(
        el("li", { class: check.ok ? "check-ok" : "check-bad" },
          mark(check.ok ? "verified" : "refused", 14),
          el("span", { class: "check-name", text: `${check.name}: ${check.ok ? "pass" : "fail"}` }),
          check.detail ? el("span", { class: "check-detail", text: check.detail }) : null),
      );
    }
    box.append(list);
  }
  if (card) {
    const details = el("details", { class: "json" }, el("summary", { text: "View card JSON" }), el("pre", { text: JSON.stringify(card, null, 2) }));
    box.append(details);
  }
  return box;
}

/** Live trace panel bound to a Trace. */
export function mountTrace(container, trace) {
  const list = el("ol", { class: "trace-list" });
  const empty = el("p", { class: "trace-empty", text: "No steps yet. Run the demo or ask the assistant to contact a supplier." });
  container.replaceChildren(empty, list);
  const render = (entry) => {
    if (!entry) {
      list.replaceChildren();
      empty.hidden = false;
      return;
    }
    empty.hidden = true;
    const markName = entry.status === "ok" ? "verified" : entry.status === "bad" ? "refused" : entry.status === "warn" ? "classical" : "info";
    const statusWord = { ok: "pass", bad: "fail", warn: "warning", info: "step" }[entry.status] || "step";
    const item = el("li", { class: `trace-item trace-${entry.status}`, "data-status": entry.status },
      el("span", { class: "trace-mark" }, mark(markName, 16)),
      el("div", { class: "trace-body" },
        el("p", { class: "trace-meta" },
          el("span", { class: "trace-actor", text: entry.actor }),
          el("span", { class: "visually-hidden", text: ` (${statusWord}) ` }),
          el("span", { class: "trace-time", text: `+${(entry.ms / 1000).toFixed(2)} s` })),
        el("p", { class: "trace-title", text: entry.title }),
        entry.detail ? el("p", { class: "trace-detail", text: entry.detail }) : null));
    list.append(item);
    container.scrollTop = container.scrollHeight;
  };
  for (const entry of trace.entries) render(entry);
  trace.subscribe(render);
}
