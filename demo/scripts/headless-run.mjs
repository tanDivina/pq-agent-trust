#!/usr/bin/env node
// Drive the built demo in headless Chrome and print what happened.
//
//   node scripts/headless-run.mjs [--out <folder for screenshots>] [--checker <url>]
//
// Needs a local Chrome (CHROME_PATH, or the default macOS/Linux install paths) and a
// build (npm run build). Starts the local servers itself.
//
// --local-dist checks a production build before it is deployed: build with the real
// PQAT_BASE_* URLs, then run this with the same env. Chrome is told to answer every request
// to those four origins from dist/ (through the local servers), so the pages, cards and pins
// under test are the new ones, not what is live. Requests to anything else (the readiness
// checker, for one) go out for real.

import { existsSync } from "node:fs";
import { mkdir } from "node:fs/promises";
import path from "node:path";
import puppeteer from "puppeteer-core";
import { SITES, DEMO_DIR } from "../sites.config.mjs";
import { serveAll } from "./serve.mjs";

const args = process.argv.slice(2);
const arg = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : fallback;
};
const OUT = arg("out", path.join(DEMO_DIR, ".headless"));
const CHECKER = arg("checker", "");
const LOCAL_DIST = args.includes("--local-dist");
const CHROME = process.env.CHROME_PATH || [
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome",
  "/usr/bin/chromium",
].find((p) => existsSync(p));

const failures = [];
function expect(ok, message) {
  console.log(`${ok ? "PASS" : "FAIL"}  ${message}`);
  if (!ok) failures.push(message);
}

/** Answer requests to the configured site origins from the local servers (see --local-dist). */
async function serveOriginsFromDist(page) {
  const ports = new Map(Object.values(SITES).map((site) => [new URL(site.base).origin, site.port]));
  await page.setRequestInterception(true);
  page.on("request", async (request) => {
    let url;
    try {
      url = new URL(request.url());
    } catch {
      return request.continue();
    }
    const port = ports.get(url.origin);
    if (!port) return request.continue();
    try {
      const local = await fetch(`http://127.0.0.1:${port}${url.pathname}${url.search}`, { method: request.method() === "OPTIONS" ? "OPTIONS" : "GET" });
      const headers = Object.fromEntries(local.headers);
      delete headers["content-length"];
      await request.respond({ status: local.status, headers, body: Buffer.from(await local.arrayBuffer()) });
    } catch (error) {
      await request.abort().catch(() => {});
    }
  });
}

async function main() {
  if (!CHROME) throw new Error("No Chrome found. Set CHROME_PATH.");
  await mkdir(OUT, { recursive: true });
  const server = await serveAll();
  const browser = await puppeteer.launch({ executablePath: CHROME, headless: true, args: ["--no-first-run", "--no-default-browser-check"] });
  const errors = [];
  try {
    const page = await browser.newPage();
    await page.setViewport({ width: 1360, height: 1000 });
    page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
    page.on("console", (m) => {
      if (m.type() === "error") errors.push(`console: ${m.text()}`);
    });

    if (LOCAL_DIST) {
      await serveOriginsFromDist(page);
      console.log(`      --local-dist: ${Object.values(SITES).map((s) => new URL(s.base).origin).join(", ")} answered from dist/`);
    }

    // 0. First impression: the page names the three supplier origins and contacts none of
    // them until the visitor approves (spec section 3.2), then checks all three.
    await page.goto(SITES.buyer.base, { waitUntil: "domcontentloaded" });
    await page.waitForSelector("#board-run", { timeout: 60000 });
    await new Promise((r) => setTimeout(r, 1500));
    if (await page.$eval("body", (b) => b.dataset.demo !== undefined)) throw new Error("The board ran before the visitor approved.");
    await page.click("#board-run");
    await page.waitForSelector("body[data-demo]", { timeout: 60000 });
    const hero = await page.$eval("h1", (e) => e.textContent);
    console.log(`      hero: "${hero}"`);
    const statSource = await page.$eval(".stat-source a", (e) => e.href);
    expect(statSource === "https://csrc.nist.gov/pubs/ir/8547/final", `sourced stat links to NIST IR 8547 (${statSource})`);
    await page.waitForSelector("body[data-board=done]", { timeout: 60000 });
    const columns = await page.$$eval("#demo-suppliers .board-col", (nodes) => nodes.map((n) => ({
      name: n.querySelector("h3").textContent,
      state: n.dataset.board,
      pill: n.querySelector(".pill").textContent,
      check: n.querySelector(".board-check").textContent,
      proof: n.querySelector(".board-proof blockquote")?.textContent || "",
      tls: n.querySelector(".board-tls")?.textContent || "",
    })));
    for (const c of columns) console.log(`      board: ${c.name.padEnd(24)} ${c.pill.padEnd(26)} ${c.check}${c.tls ? `\n             ${c.tls}` : ""}`);
    expect(columns.length === 3 && columns.map((c) => c.state).join() === "verified,refused,refused", "verdict board filled in on load: verified, refused, refused");
    expect(/trusted-kid: fail/.test(columns[1].check) && /hybrid-required: fail/.test(columns[2].check), "board names the deciding check for each refusal");
    expect(/payment card number/.test(columns[1].proof), `board shows the planted line, read from Quick Cacao's served network file: "${columns[1].proof.slice(0, 60)}..."`);
    const verifySteps = await page.$$eval("#verify-steps pre.cmd", (n) => n.map((e) => e.textContent));
    expect(verifySteps.length >= 3 && verifySteps.every((t) => !/undefined|null/.test(t)), `verify-it-yourself shows ${verifySteps.length} copy-and-paste commands`);
    const transport = await page.$eval("#board-transport", (e) => (e.hidden ? "" : e.textContent));
    if (transport) console.log(`      transport: ${transport.slice(0, 200)}`);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow <= 0, `home page has no sideways scroll at 1360 px (overflow ${overflow} px)`);
    await page.setViewport({ width: 390, height: 800 });
    const narrow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(narrow <= 0, `home page has no sideways scroll at 390 px (overflow ${narrow} px)`);
    await page.setViewport({ width: 1360, height: 1000 });
    await page.screenshot({ path: path.join(OUT, "0-first-screen.png") });

    // 1. Scripted demo, default policy, run again by hand.
    await page.waitForNetworkIdle({ idleTime: 500, timeout: 60000 }).catch(() => {});
    const status = await page.$eval("#assistant-status", (e) => e.textContent);
    expect(/needs your own AI provider key|connected/i.test(status), `assistant booted: "${status.slice(0, 70)}..."`);
    await page.waitForFunction(() => !document.querySelector("#demo-run").disabled, { timeout: 60000 });
    await page.click("#demo-run");
    await page.waitForFunction(() => document.body.dataset.demo && !document.querySelector("#demo-run").disabled, { timeout: 60000 });
    const outcome = await page.evaluate(() => window.__pqatOutcome);
    for (const v of outcome.verdicts) console.log(`      ${v.label.padEnd(24)} ${v.decision.padEnd(7)} ${v.level.padEnd(15)} ${v.reason}`);
    const d = Object.fromEntries(outcome.verdicts.map((v) => [v.label, v]));
    expect(d["Isla Cacao Cooperative"].decision === "allow", "Isla Cacao verified (pq-hybrid)");
    expect(d["Quick Cacao Traders"].decision === "refuse" && d["Quick Cacao Traders"].level === "invalid", "Quick Cacao refused (tampered card)");
    expect(d["Old Mill Cacao"].decision === "refuse" && d["Old Mill Cacao"].level === "classical-only", "Old Mill refused (classical-only)");
    expect(outcome.chosen && outcome.chosen.total === 174, `order draft chosen: ${JSON.stringify(outcome.chosen)}`);
    const traceCount = await page.$$eval(".trace-item", (n) => n.length);
    expect(traceCount > 20, `trace panel shows ${traceCount} steps`);
    await page.screenshot({ path: path.join(OUT, "1-demo-pq-hybrid.png"), fullPage: true });

    // 2. Same, classical-ok policy.
    await page.select("#demo-policy", "classical-ok");
    await page.click("#demo-run");
    await page.waitForFunction(() => document.body.dataset.demo && !document.querySelector("#demo-run").disabled, { timeout: 60000 });
    const o2 = await page.evaluate(() => window.__pqatOutcome);
    const old = o2.verdicts.find((v) => v.label === "Old Mill Cacao");
    expect(old.decision === "warn", "classical-ok: Old Mill shown as a warning");

    // 3. The runtime's own consent card, wrapped by the guard: allow Isla, allow Quick.
    await page.select("#demo-policy", "pq-hybrid");
    await page.evaluate(() => document.querySelector("#demo-run").click());
    await page.waitForFunction(() => window.__pqatOutcome && !document.querySelector("#demo-run").disabled, { timeout: 60000 });
    const ask = async (peerHost, label, button) => {
      const before = await page.$$eval("#ns-msgs .ns-consent", (n) => n.length);
      const pending = page.evaluate(async (h, l) => {
        const { AssistantMount } = await import("./js/assistant-mount.js");
        return AssistantMount.engine.onConsent({ kind: "network", peerLabel: l, peerOrigin: h, requestText: "Price for 12 kg of 100% cacao paste delivered to Cayo Lumen?" });
      }, peerHost, label);
      await page.waitForFunction((n) => document.querySelectorAll("#ns-msgs .ns-consent").length > n, { timeout: 10000 }, before);
      await page.evaluate((b) => {
        const cards = document.querySelectorAll("#ns-msgs .ns-consent");
        cards[cards.length - 1].querySelector(`button[data-d="${b}"]`).click();
      }, button);
      return { decision: await pending, clicked: button };
    };
    const islaHost = new URL(SITES.isla.base).host;
    const quickHost = new URL(SITES.quick.base).host;
    const r1 = await ask(islaHost, "Isla Cacao Cooperative", "always");
    expect(r1.decision === "allow", `runtime consent card ("${r1.clicked}") then guard: Isla -> ${r1.decision}`);
    const r2 = await ask(quickHost, "Quick Cacao Traders", "allow");
    expect(r2.decision === "decline", `runtime consent card ("${r2.clicked}") then guard: Quick -> ${r2.decision}`);
    const chatVerdicts = await page.$$eval(".pq-chat-verdict .verdict-label", (n) => n.map((e) => e.textContent));
    expect(chatVerdicts.length === 2, `verdicts shown in chat: ${chatVerdicts.join(" | ")}`);
    await page.$eval("#assistant", (e) => e.scrollIntoView());
    await page.screenshot({ path: path.join(OUT, "2-assistant-consent.png") });

    // 4. Check any agent: a demo supplier network URL.
    const checkUrl = new URL("check.html", SITES.buyer.base);
    checkUrl.searchParams.set("url", `${SITES.quick.base}quick_cacao_supplier`);
    await page.goto(checkUrl.href, { waitUntil: "networkidle0" });
    if (CHECKER) {
      await page.evaluate((c) => { document.querySelector("#check-checker").value = c; }, CHECKER);
    }
    await page.waitForSelector("body[data-check=done]", { timeout: 60000 });
    const cardLabel = await page.$eval("#card-result .verdict-label", (e) => e.textContent);
    const tlsText = await page.$eval("#tls-result", (e) => e.textContent.trim());
    expect(/Refused/.test(cardLabel), `check page, tampered supplier: "${cardLabel}"`);
    expect(tlsText.length > 0 && !/score \d+\/100/.test(tlsText) ? /could not be reached|refused or failed|blocked/i.test(tlsText) : true, `check page, transport: "${tlsText.slice(0, 120)}"`);
    await page.screenshot({ path: path.join(OUT, "3-check-tampered.png"), fullPage: true });

    // 5. Check page against a public host with the real checker, if one was given.
    if (CHECKER) {
      const u = new URL("check.html", SITES.buyer.base);
      u.searchParams.set("url", "https://cloudflare.com/");
      await page.goto(u.href, { waitUntil: "domcontentloaded" });
      await page.evaluate((c) => { localStorage.setItem("pqat-checker-url", c); }, CHECKER);
      await page.goto(u.href, { waitUntil: "domcontentloaded" });
      await page.waitForSelector("body[data-check=done]", { timeout: 90000 });
      const tls = await page.$eval("#tls-result", (e) => e.textContent.replace(/\s+/g, " ").slice(0, 200));
      const card2 = await page.$eval("#card-result", (e) => e.textContent.replace(/\s+/g, " ").slice(0, 120));
      expect(/score \d+\/100/.test(tls), `real checker on cloudflare.com: "${tls}"`);
      expect(/Unreachable/.test(card2), `card on cloudflare.com (no card, no CORS) shown as unreachable: "${card2.slice(0, 80)}"`);
      await page.screenshot({ path: path.join(OUT, "4-check-cloudflare.png"), fullPage: true });
    }

    // 6. Supplier pages check their own card.
    for (const id of ["isla", "quick", "oldmill"]) {
      await page.goto(SITES[id].base, { waitUntil: "networkidle0" });
      await page.waitForFunction(() => {
        const b = document.querySelector("#own-card pq-agent-badge");
        return b && b.getAttribute("state") && b.getAttribute("state") !== "loading";
      }, { timeout: 30000 });
      const label = await page.$eval("#own-card pq-agent-badge", (e) => `${e.getAttribute("state")} (${e.getAttribute("level")})`);
      const price = await page.$eval("#offer-facts", (e) => e.textContent.replace(/\s+/g, " "));
      console.log(`      ${id.padEnd(8)} own card: ${label}; offer: ${price.slice(0, 80)}`);
      expect(id === "isla" ? /^verified/.test(label) : /^refused/.test(label), `${id} page: <pq-agent-badge> from packages/web shows ${label}`);
      await page.screenshot({ path: path.join(OUT, `5-supplier-${id}.png`), fullPage: true });
    }

    // Expected: the unreachable or refusing checker, 404 probes, and public hosts without CORS on card paths.
    const relevant = errors.filter((e) => !/favicon|net::ERR_CONNECTION_REFUSED|net::ERR_FAILED|status of 40[04]|status of 429|blocked by CORS policy/.test(e));
    expect(relevant.length === 0, `no page errors${relevant.length ? `: ${relevant.join(" || ")}` : ""}`);
    if (errors.length !== relevant.length) console.log(`      (ignored ${errors.length - relevant.length} expected network errors: unreachable or rate-limited checker, 404 probes)`);
  } finally {
    await browser.close();
    await server.close();
  }
  console.log(`\nScreenshots: ${OUT}`);
  if (failures.length) {
    console.log(`${failures.length} check(s) failed.`);
    process.exit(1);
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
