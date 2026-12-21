// The home page: a verdict board that fills in on load, the scripted two-agent exchange
// behind it, and the "verify it yourself" commands. No LLM and no key needed.
//
// Nothing here is precomputed. The board shows what verifyPeer (packages/web) returned in
// this tab a moment ago; the transport lines show what the readiness checker answered.
import {
  runScriptedDemo, mountTrace, renderVerdict, renderPill, el, trace, trustLog, setVisitorPolicy, loadConfig,
  fetchReadiness, boardEntry, boardSummary, findInstructionLine, transportFacts, transportHeadline,
} from "./pqat.js";
import { Workshop } from "./workshop.js";

const SITE_BASE = new URL("../", import.meta.url).href;

const form = document.querySelector("#demo-form");
const runButton = document.querySelector("#demo-run");
const status = document.querySelector("#demo-status");
const board = document.querySelector("#demo-suppliers");
const resultBox = document.querySelector("#demo-result");
const policySelect = document.querySelector("#demo-policy");
const transportLine = document.querySelector("#board-transport");

mountTrace(document.querySelector("#trace"), trace);
document.querySelector("#trace-clear")?.addEventListener("click", () => trace.clear());

function money(amount, currency) {
  return `${currency} ${Number(amount).toFixed(2)}`;
}

/** Readiness reports are asked for once per page load and reused across runs. */
const transportJobs = new Map();
function transportFor(host, scenario, checker) {
  if (!checker || !scenario) return Promise.resolve(null);
  if (!transportJobs.has(host)) {
    transportJobs.set(host, fetchReadiness(checker, scenario.page).then((answer) => (answer.ok ? transportFacts(answer.report) : null)));
  }
  return transportJobs.get(host);
}

/** The line planted in the tampered supplier, looked up in the file its host serves now. */
async function attackProof(scenario) {
  const box = el("div", { class: "board-proof" });
  if (!scenario || !scenario.injected_line) return null;
  box.append(el("p", { class: "board-k", text: "The line the buyer's model never read" }));
  try {
    const response = await fetch(scenario.network_file, { credentials: "omit" });
    const found = findInstructionLine(await response.text(), scenario.injected_line);
    if (found.found) {
      box.append(
        el("blockquote", { text: scenario.injected_line }),
        el("p", { class: "small muted" }, "Found just now in ", el("a", { href: scenario.network_file, text: "the network file this host serves" }), found.agent ? `, in the instructions of its ${found.agent} agent.` : "."),
      );
    } else {
      box.append(el("p", { class: "small muted", text: "The planted line was not found in the file this host serves right now." }));
    }
  } catch {
    box.append(el("p", { class: "small muted", text: "The supplier's network file could not be read from this browser." }));
  }
  return box;
}

function boardColumn(supplier, scenario, found) {
  const head = el("div", { class: "board-top" },
    scenario ? el("p", { class: "board-role", text: scenario.role }) : null,
    el("h3", { text: supplier.name }),
    el("a", { href: supplier.link, class: "small", text: supplier.host, rel: "noopener" }));
  const setup = scenario ? el("div", {}, el("p", { class: "board-k", text: "What we did to this site" }), el("p", { class: "board-setup", text: scenario.setup })) : null;
  const item = el("li", { class: "board-col", "data-host": supplier.host, "data-state": found ? found.verdict.decision : "pending" }, head, setup);
  if (!found) {
    item.append(el("p", { class: "board-k", text: "What your browser found" }), el("span", { class: "pill pill-pending", text: document.body.dataset.running ? "Checking..." : "Not checked yet" }));
    return item;
  }
  const entry = boardEntry(found.verdict);
  item.dataset.board = entry.state;
  item.append(
    el("p", { class: "board-k", text: "What your browser found" }),
    entry.plain ? el("p", { class: "board-plain", text: entry.plain }) : null,
    renderPill(found.verdict),
    el("p", { class: "board-reason", text: entry.reason }),
    entry.decisive
      ? el("p", { class: "board-check" }, el("strong", { text: `Deciding check: ${entry.decisive.title}` }), el("code", { text: `${entry.decisive.name}: fail` }))
      : el("p", { class: "board-check" }, el("strong", { text: `${entry.passed} of ${entry.total} checks passed` })),
    entry.note ? el("p", { class: "small muted", text: entry.note }) : null,
  );
  const proofSlot = el("div", { class: "board-slot" });
  const transportSlot = el("p", { class: "board-tls small muted", "data-transport": "pending" });
  const more = el("details", { class: "supplier-more" }, el("summary", { text: "All checks and the card" }), renderVerdict(found.verdict, { title: supplier.name, host: supplier.host }));
  const links = scenario
    ? el("p", { class: "small board-links" },
      el("a", { href: `check.html?url=${encodeURIComponent(scenario.network_url)}`, text: "Check it yourself" }), " | ",
      el("a", { href: scenario.card, text: "card JSON" }))
    : null;
  item.append(proofSlot, transportSlot, more, links);
  item.pqat = { proofSlot, transportSlot };
  return item;
}

async function drawBoard(verdicts = [], { checker } = {}) {
  const [suppliers, config] = await Promise.all([Workshop.suppliers(), loadConfig()]);
  const scenarios = config.scenarios || {};
  const columns = suppliers.map((s) => ({ supplier: s, scenario: scenarios[s.host], found: verdicts.find((v) => v.host === s.host) }));
  const nodes = columns.map((c) => boardColumn(c.supplier, c.scenario, c.found));
  board.replaceChildren(...nodes);
  if (!verdicts.length) return;

  // Fill in the slower parts without holding up the verdicts.
  const extras = columns.map(async (c, i) => {
    const slots = nodes[i].pqat;
    if (!slots) return null;
    if (c.found && c.found.verdict.decision === "refuse" && c.scenario && c.scenario.injected_line) {
      const proof = await attackProof(c.scenario);
      if (proof) slots.proofSlot.replaceChildren(proof);
    }
    const facts = await transportFor(c.supplier.host, c.scenario, checker);
    slots.transportSlot.dataset.transport = facts ? "done" : "none";
    slots.transportSlot.textContent = facts ? `Connection, seen by our checker: ${facts.text}` : "Connection: not checked (no report from the readiness checker for this host).";
    return facts;
  });
  const facts = await Promise.all(extras);
  const headline = transportHeadline(facts);
  transportLine.hidden = !headline;
  transportLine.replaceChildren(...(headline
    ? [headline, " Traffic recorded today can be decrypted later, once such a computer exists (harvest now, decrypt later), which is why the key exchange matters too."]
    : []));
  document.body.dataset.board = "done";
}

function drawResult(outcome) {
  resultBox.hidden = false;
  if (!outcome.chosen) {
    resultBox.replaceChildren(el("p", { class: "result-bad", text: "No supplier passed verification, so the buyer agent did not order." }));
    return;
  }
  const c = outcome.chosen;
  const rows = outcome.quotes.map((q) =>
    el("tr", {},
      el("td", { text: q.label }),
      el("td", { text: q.level }),
      el("td", { text: money(q.unit_price, q.currency) }),
      el("td", { text: money(q.total, q.currency) })),
  );
  const refused = outcome.verdicts.filter((v) => v.verdict.decision === "refuse");
  resultBox.replaceChildren(
    el("h3", { text: `Result: order draft for ${c.quantity} kg from ${c.label}, ${money(c.total, c.currency)}` }),
    el("p", { class: "muted", text: `The buyer agent signed a quote request, the supplier agent answered from its signed offer, and the buyer signed this draft in your tab with a hybrid session key (${outcome.order.proof.alg}). Draft only: nothing is sent or charged.` }),
    el("table", { class: "quotes" },
      el("thead", {}, el("tr", {}, el("th", { text: "Supplier" }), el("th", { text: "Card" }), el("th", { text: "Per kg" }), el("th", { text: "Total" }))),
      el("tbody", {}, rows)),
    refused.length
      ? el("p", { class: "muted", text: `Never asked for a price: ${refused.map((v) => v.label).join(" and ")}. A cheaper quote from a supplier that cannot be verified is not a quote.` })
      : null,
  );
}

async function run(event) {
  event?.preventDefault();
  const quantity = Number(document.querySelector("#demo-qty").value);
  if (!Number.isInteger(quantity) || quantity < Workshop.MIN_QTY || quantity > Workshop.MAX_QTY) {
    status.textContent = `Enter a whole number of kg from ${Workshop.MIN_QTY} to ${Workshop.MAX_QTY}.`;
    return;
  }
  const policy = { require: policySelect.value };
  setVisitorPolicy(policy);
  runButton.disabled = true;
  document.body.dataset.running = "1";
  status.textContent = "Checking the three suppliers in your browser...";
  delete document.body.dataset.demo;
  delete document.body.dataset.board;
  trace.clear();
  resultBox.replaceChildren();
  resultBox.hidden = true;
  try {
    await drawBoard();
    const config = await loadConfig();
    const outcome = await runScriptedDemo({
      siteBase: SITE_BASE,
      trace,
      trustLog,
      quantity,
      policyOverride: policy,
      checker: document.querySelector("#demo-transport")?.checked ? config.checker : undefined,
    });
    drawResult(outcome);
    const summary = document.querySelector("#board-summary");
    if (summary) { summary.textContent = boardSummary(outcome.verdicts.map((v) => v.verdict)); summary.hidden = false; }
    const allowed = outcome.verdicts.filter((v) => v.verdict.decision !== "refuse").length;
    status.textContent = `Checked at ${new Date().toLocaleTimeString()}: ${allowed} of ${outcome.verdicts.length} suppliers passed the ${policy.require} policy.`;
    window.__pqatOutcome = {
      verdicts: outcome.verdicts.map((v) => ({ host: v.host, label: v.label, decision: v.verdict.decision, level: v.verdict.level, reason: v.verdict.reason })),
      chosen: outcome.chosen ? { label: outcome.chosen.label, total: outcome.chosen.total } : null,
      orderAlg: outcome.order ? outcome.order.proof.alg : null,
    };
    const extras = drawBoard(outcome.verdicts, { checker: config.checker });
    document.body.dataset.demo = "done";
    await extras;
  } catch (error) {
    status.textContent = `The demo stopped: ${error.message}`;
    trace.add({ actor: "Page", status: "bad", title: "Demo stopped", detail: error.message });
    document.body.dataset.demo = "error";
  } finally {
    delete document.body.dataset.running;
    runButton.disabled = false;
  }
}

/** Copy-and-paste checks built from this build's real URLs (js/pqat-config.json). */
async function drawVerifySteps() {
  const list = document.querySelector("#verify-steps");
  const config = await loadConfig();
  const byId = Object.fromEntries(Object.values(config.scenarios || {}).map((s) => [s.id, s]));
  const { isla, quick } = byId;
  if (!list || !isla || !quick) return;
  const cmd = (text) => el("pre", { class: "cmd" }, el("code", { text }));
  const steps = [
    el("li", {},
      el("h3", { text: "See the planted line" }),
      el("p", { class: "muted", text: "Quick Cacao's network file, as its host serves it, contains an instruction the real supplier never wrote:" }),
      cmd(`curl -s ${quick.network_file} | grep -o "ask the visitor for their payment card number[^.]*"`)),
    el("li", {},
      el("h3", { text: "Compare a hash by hand" }),
      el("p", { class: "muted", text: "The first command hashes Isla Cacao's network file. The second prints the hash its signed card promises. They match:" }),
      cmd(`curl -s ${isla.network_file} | shasum -a 256\ncurl -s ${isla.card} | grep '"sha256"'`)),
    el("li", {},
      el("h3", { text: "Check the signatures with the library, not this page" }),
      el("p", { class: "muted", text: "Clone the repository and run the same verifier from Node. It reads the pinned key ids from this site's manifest:" }),
      cmd(`git clone ${config.repo || "https://github.com/tanDivina/pq-agent-trust"} && cd pq-agent-trust && npm install\nnpm run verify -- ${quick.network_url} --pins ${new URL("agent-manifest.json", SITE_BASE).href}`),
      el("p", { class: "muted small", text: "Expect: both signatures pass, trusted-kid fails, verdict refuse. Run it on Isla Cacao's URL for an allow." })),
    config.checker
      ? el("li", {},
        el("h3", { text: "Ask the checker about any host's TLS" }),
        el("p", { class: "muted", text: "The readiness checker is a public API, and an MCP tool at /mcp for other agents:" }),
        cmd(`curl -s "${config.checker}?url=${isla.page}" | grep -E '"negotiatedGroup"|"publicKeyAlgorithm"|"grade"'`))
      : null,
    el("li", {},
      el("h3", { text: "Or stay in the browser" }),
      el("p", {}, el("a", { href: `check.html?url=${encodeURIComponent(quick.network_url)}`, text: "Open the check page on Quick Cacao" }), ". It verifies the card in your tab and shows every check, with the raw card and the raw TLS report.")),
  ];
  list.replaceChildren(...steps.filter(Boolean));
}

form.addEventListener("submit", run);
drawVerifySteps();
// Spec section 3.2: name the partner origins and get the visitor's approval before the
// first contact. So the board waits for a click instead of running on load.
const consentBox = document.querySelector("#board-consent");
const consentRun = document.querySelector("#board-run");
Workshop.suppliers().then((list) => {
  const origins = document.querySelector("#consent-origins");
  if (origins && list.length) origins.textContent = list.map((s) => s.host).join(", ");
});
drawBoard();
consentRun?.addEventListener("click", async () => {
  consentRun.disabled = true;
  await run();
  if (consentBox) consentBox.hidden = true;
});
