// "Check any agent": verify a site's PQ Agent Card in this browser and ask the readiness
// checker about its TLS. When the checker cannot be reached, say so; never show made-up
// results.
import { verifyPeer, fetchReadiness, schemeFor, renderVerdict, mountTrace, el, mark, Trace, loadConfig } from "./pqat.js";

const trace = new Trace();
mountTrace(document.querySelector("#trace"), trace);

const form = document.querySelector("#check-form");
const urlInput = document.querySelector("#check-url");
const checkerInput = document.querySelector("#check-checker");
const policySelect = document.querySelector("#check-policy");
const cardBox = document.querySelector("#card-result");
const tlsBox = document.querySelector("#tls-result");
const status = document.querySelector("#check-status");
const CHECKER_KEY = "pqat-checker-url";

/** Turn what the visitor typed into a site base, a host and maybe a network name. */
export function parseTarget(raw) {
  let text = String(raw || "").trim();
  if (!text) throw new Error("Enter a URL or a host name.");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    const host = text.split("/")[0];
    text = `${schemeFor(host)}//${text}`;
  }
  const url = new URL(text);
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("Only http and https URLs can be checked.");
  url.hash = "";
  url.search = "";
  let networkName;
  let path = url.pathname;
  if (path.endsWith("/agent-manifest.json")) path = path.slice(0, -"agent-manifest.json".length);
  else if (path.endsWith("/.well-known/pq-agent-card.json")) path = path.slice(0, -".well-known/pq-agent-card.json".length);
  else if (!path.endsWith("/")) {
    const last = path.slice(path.lastIndexOf("/") + 1);
    path = path.slice(0, path.lastIndexOf("/") + 1);
    if (last && !last.includes(".")) networkName = decodeURIComponent(last);
  }
  const siteBase = `${url.origin}${path}`;
  return { siteBase, host: url.host, networkName, pageUrl: url.href };
}

function renderReadiness(report) {
  const grade = report.grade || "unknown";
  const markName = grade === "pq-ready" ? "verified" : grade === "pq-partial" ? "classical" : "refused";
  const label = { "pq-ready": "Post-quantum ready", "pq-partial": "Post-quantum, with legacy TLS", classical: "Classical key exchange only", unreachable: "Unreachable" }[grade] || grade;
  const box = el("article", { class: `verdict verdict-${grade === "pq-ready" ? "verified" : grade === "pq-partial" ? "classical" : "refused"}` });
  box.append(
    el("header", { class: "verdict-head" }, mark(markName, 28),
      el("div", {}, el("h3", { text: report.target ? report.target.host : "Transport" }), el("p", { class: "verdict-label", text: `${label}, score ${report.score}/100` }))),
  );
  const facts = el("dl", { class: "facts" });
  const add = (t, v) => v !== undefined && v !== null && v !== "" && facts.append(el("dt", { text: t }), el("dd", { text: String(v) }));
  add("Checked at", report.checkedAt);
  add("TLS version", report.tls && report.tls.version);
  add("Key exchange", report.tls && report.tls.negotiatedGroup);
  add("Post-quantum key exchange", report.tls ? (report.tls.pqKeyExchange ? "yes" : "no") : "");
  add("Certificate", report.certificate ? `${report.certificate.publicKeyAlgorithm || report.certificate.keyAlg || ""} ${report.certificate.keyBits || ""}, signed ${report.certificate.signatureAlgorithm || report.certificate.sigAlg || ""}`.trim() : "");
  add("Legacy TLS 1.0/1.1", report.legacy ? (report.legacy.tls10 || report.legacy.tls11 ? "still accepted" : "off") : "");
  add("Agent card (checker view)", report.agentCard ? `${report.agentCard.level}${report.agentCard.found ? "" : " (not found)"}` : "");
  box.append(facts);
  if (Array.isArray(report.probes) && report.probes.length) {
    const list = el("ul", { class: "checks" });
    for (const p of report.probes) {
      list.append(el("li", { class: p.supported ? "check-ok" : "check-bad" }, mark(p.supported ? "verified" : "refused", 14),
        el("span", { class: "check-name", text: `${p.group}: ${p.supported ? "accepted" : "not accepted"}` })));
    }
    box.append(el("h4", { text: "Key exchange probes" }), list);
  }
  if (Array.isArray(report.findings) && report.findings.length) {
    const list = el("ul", { class: "findings" });
    for (const f of report.findings) {
      list.append(el("li", { class: `finding finding-${f.severity}` }, el("strong", { text: `${f.title} (${f.severity})` }), f.detail ? el("span", { text: ` ${f.detail}` }) : null, f.fix ? el("span", { class: "muted", text: ` Fix: ${f.fix}` }) : null));
    }
    box.append(el("h4", { text: "Findings" }), list);
  }
  box.append(el("p", { class: "small muted", text: "The checker sees the TLS handshake, which a browser cannot. It does not verify card signatures; this page does that above." }));
  box.append(el("details", { class: "json" }, el("summary", { text: "View report JSON" }), el("pre", { text: JSON.stringify(report, null, 2) })));
  return box;
}

async function check(event) {
  event?.preventDefault();
  let target;
  try {
    target = parseTarget(urlInput.value);
  } catch (error) {
    status.textContent = error.message;
    return;
  }
  const checker = checkerInput.value.trim();
  try {
    localStorage.setItem(CHECKER_KEY, checker);
  } catch {
    // Private mode: fine, nothing to keep.
  }
  trace.clear();
  status.textContent = `Checking ${target.host}...`;
  document.body.dataset.check = "running";
  cardBox.replaceChildren(el("p", { class: "muted", text: "Fetching and verifying the card in this browser..." }));
  tlsBox.replaceChildren(el("p", { class: "muted", text: checker ? "Asking the readiness checker..." : "No checker URL set." }));

  trace.add({ actor: "Checker page", status: "info", title: `Target ${target.siteBase}`, detail: target.networkName ? `Network ${target.networkName}.` : "All networks on the card." });
  // Key pins: the demo suppliers' kids as this site's buyer pins them; other hosts are unpinned,
  // so a valid card there is a warning, not a pass.
  const pins = ((await loadConfig()).pins || {})[target.host] || [];
  trace.add({ actor: "Checker page", status: "info", title: pins.length ? `Pinned key for ${target.host}` : `No pinned key for ${target.host}`, detail: pins.length ? `Expecting kid ${pins[0].slice(0, 10)}... (pinned by this site's buyer agent).` : "A valid card can only be shown as a warning without a pin." });
  const cardJob = verifyPeer({
    host: target.host,
    siteBase: target.siteBase,
    networkName: target.networkName,
    pinnedKids: pins,
    policy: { require: policySelect.value, on_missing_card: "refuse" },
    onStep: (c) => trace.add({ actor: "Verifier", status: c.ok ? "ok" : "bad", title: `${c.name}: ${c.ok ? "pass" : "fail"}`, detail: c.detail || "" }),
  }).then((verdict) => {
    trace.add({ actor: "Verifier", status: verdict.decision === "allow" ? "ok" : verdict.decision === "warn" ? "warn" : "bad", title: `Card verdict: ${verdict.decision}`, detail: verdict.reason });
    cardBox.replaceChildren(renderVerdict(verdict, { host: target.host }));
    return verdict;
  });

  const tlsJob = checker
    ? fetchReadiness(checker, target.pageUrl, {
      retryOnRateLimit: true,
      onWait: (ms) => tlsBox.replaceChildren(el("p", { class: "muted", text: `The checker is busy with this address. Trying once more in ${Math.round(ms / 1000)} seconds...` })),
    }).then((answer) => {
      if (answer.ok) {
        trace.add({ actor: "Readiness checker", status: answer.report.tls && answer.report.tls.pqKeyExchange ? "ok" : "warn", title: `Transport grade: ${answer.report.grade}`, detail: `Score ${answer.report.score}/100.` });
        tlsBox.replaceChildren(renderReadiness(answer.report));
      } else {
        trace.add({ actor: "Readiness checker", status: "bad", title: "No transport result", detail: answer.error });
        tlsBox.replaceChildren(el("div", { class: "notice notice-bad", role: "alert" }, mark("missing", 20), el("p", { text: answer.error })));
      }
      return answer;
    })
    : Promise.resolve(null);

  const [verdict] = await Promise.all([cardJob, tlsJob]);
  status.textContent = `Done: card ${verdict.decision} (${verdict.level}).`;
  document.body.dataset.check = "done";
}

async function init() {
  const config = await loadConfig();
  let saved = "";
  try {
    saved = localStorage.getItem(CHECKER_KEY) || "";
  } catch {
    saved = "";
  }
  checkerInput.value = saved || config.checker || "";
  const quick = document.querySelector("#quick-targets");
  for (const t of config.examples || []) {
    const button = el("button", { type: "button", class: "chip", text: t.label });
    button.addEventListener("click", () => {
      urlInput.value = t.url;
      check();
    });
    quick.append(button);
  }
  const params = new URLSearchParams(location.search);
  if (params.get("url")) {
    urlInput.value = params.get("url");
    check();
  }
}

form.addEventListener("submit", check);
init();
