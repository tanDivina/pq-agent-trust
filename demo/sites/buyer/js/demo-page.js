// The scripted trust demo on the home page: no LLM and no key needed.
import { runScriptedDemo, mountTrace, renderVerdict, renderPill, el, trace, trustLog, setVisitorPolicy, loadConfig } from "./pqat.js";
import { Workshop } from "./workshop.js";

const SITE_BASE = new URL("../", import.meta.url).href;

const form = document.querySelector("#demo-form");
const runButton = document.querySelector("#demo-run");
const status = document.querySelector("#demo-status");
const suppliersBox = document.querySelector("#demo-suppliers");
const resultBox = document.querySelector("#demo-result");
const policySelect = document.querySelector("#demo-policy");

mountTrace(document.querySelector("#trace"), trace);
document.querySelector("#trace-clear")?.addEventListener("click", () => trace.clear());

function money(amount, currency) {
  return `${currency} ${Number(amount).toFixed(2)}`;
}

async function drawSuppliers(verdicts = []) {
  const suppliers = await Workshop.suppliers();
  suppliersBox.replaceChildren(
    ...suppliers.map((s) => {
      const found = verdicts.find((v) => v.host === s.host);
      const item = el("li", { class: "supplier-row", "data-host": s.host, "data-state": found ? found.verdict.decision : "pending" },
        el("div", { class: "supplier-name" },
          el("strong", { text: s.name }),
          el("a", { href: s.link, class: "small", text: s.host, target: "_blank", rel: "noopener" })),
        found ? renderPill(found.verdict) : el("span", { class: "pill pill-pending", text: "Not checked yet" }));
      if (found) {
        const more = el("details", { class: "supplier-more" }, el("summary", { text: "Why" }), renderVerdict(found.verdict, { title: s.name, host: s.host }));
        item.append(more);
      }
      return item;
    }),
  );
}

function drawResult(outcome) {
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
    el("h3", { text: `Order draft: ${c.quantity} kg from ${c.label}, ${money(c.total, c.currency)}` }),
    el("p", { class: "muted", text: `Signed in this tab with a hybrid session key (${outcome.order.proof.alg}). Draft only: nothing is sent or charged.` }),
    el("table", { class: "quotes" },
      el("thead", {}, el("tr", {}, el("th", { text: "Supplier" }), el("th", { text: "Card" }), el("th", { text: "Per kg" }), el("th", { text: "Total" }))),
      el("tbody", {}, rows)),
    refused.length
      ? el("p", { class: "muted", text: `Not asked for a price: ${refused.map((v) => `${v.label} (${v.verdict.reason})`).join(" ")}` })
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
  status.textContent = "Running: the buyer agent is checking each supplier.";
  trace.clear();
  resultBox.replaceChildren();
  await drawSuppliers();
  try {
    const config = await loadConfig();
    const outcome = await runScriptedDemo({
      siteBase: SITE_BASE,
      trace,
      trustLog,
      quantity,
      policyOverride: policy,
      checker: document.querySelector("#demo-transport")?.checked ? config.checker : undefined,
    });
    await drawSuppliers(outcome.verdicts);
    drawResult(outcome);
    const allowed = outcome.verdicts.filter((v) => v.verdict.decision !== "refuse").length;
    status.textContent = `Done. ${allowed} of ${outcome.verdicts.length} suppliers passed the policy.`;
    document.body.dataset.demo = "done";
    window.__pqatOutcome = {
      verdicts: outcome.verdicts.map((v) => ({ host: v.host, label: v.label, decision: v.verdict.decision, level: v.verdict.level, reason: v.verdict.reason })),
      chosen: outcome.chosen ? { label: outcome.chosen.label, total: outcome.chosen.total } : null,
      orderAlg: outcome.order ? outcome.order.proof.alg : null,
    };
  } catch (error) {
    status.textContent = `The demo stopped: ${error.message}`;
    trace.add({ actor: "Page", status: "bad", title: "Demo stopped", detail: error.message });
    document.body.dataset.demo = "error";
  } finally {
    runButton.disabled = false;
  }
}

form.addEventListener("submit", run);
drawSuppliers();
