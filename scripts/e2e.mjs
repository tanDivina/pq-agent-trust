#!/usr/bin/env node
// Full local end-to-end run: the real checker, the four demo sites and headless Chrome.
//
//   npm run e2e                     # from the repo root
//   node scripts/e2e.mjs --keep     # leave the checker and demo running afterwards (Ctrl+C to stop)
//
// Steps:
//   1. build checker/bin/pqcheck (Go 1.26+) and start it on CHECKER_PORT (default 8090)
//   2. ask it about live public hosts over real TLS (default: cloudflare.com, github.com)
//   3. build the demo, then run demo/scripts/headless-run.mjs with --checker, which serves the
//      four sites, runs the buyer agent (tampered and classical-only suppliers refused), the
//      runtime consent card, the check page with a real TLS report, and the supplier badges
//   4. stop the checker
//
// Needs network access for step 2 and a local Chrome (CHROME_PATH) for step 3.

import { spawn, execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const CHECKER_DIR = path.join(ROOT, "checker");
const DEMO_DIR = path.join(ROOT, "demo");
const PORT = Number(process.env.CHECKER_PORT || 8090);
const CHECKER = `http://localhost:${PORT}`;
const HOSTS = (process.env.E2E_HOSTS || "cloudflare.com,github.com").split(",").filter(Boolean);
const KEEP = process.argv.includes("--keep");

const failures = [];
const expect = (ok, msg) => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${msg}`);
  if (!ok) failures.push(msg);
};

function run(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: "inherit", ...opts });
    child.on("exit", (code) => (code === 0 ? resolve() : reject(new Error(`${cmd} ${args.join(" ")} exited ${code}`))));
    child.on("error", reject);
  });
}

async function waitFor(url, ms = 15000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try {
      const r = await fetch(url);
      if (r.ok) return true;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  return false;
}

async function main() {
  console.log("== 1. checker: build and start");
  const bin = path.join(CHECKER_DIR, "bin", "pqcheck");
  execFileSync("go", ["build", "-o", bin, "./cmd/pqcheck"], { cwd: CHECKER_DIR, stdio: "inherit" });
  const checker = spawn(bin, ["serve"], { env: { ...process.env, PORT: String(PORT) }, stdio: ["ignore", "ignore", "inherit"] });
  const stop = () => { if (checker.exitCode === null) checker.kill("SIGTERM"); };
  process.on("SIGINT", () => { stop(); process.exit(130); });
  try {
    expect(await waitFor(`${CHECKER}/healthz`), `checker up at ${CHECKER}`);

    console.log("\n== 2. checker: real TLS probes against live public hosts");
    for (const host of HOSTS) {
      const r = await fetch(`${CHECKER}/check?url=${encodeURIComponent(`https://${host}/`)}`);
      const rep = await r.json();
      const ok = r.ok && rep.schema === "pq-agent-trust/readiness/v1";
      console.log(`      ${host.padEnd(16)} HTTP ${r.status}  ${rep.tlsVersion || "?"}  group ${rep.tls?.negotiatedGroup || "?"}  pq ${rep.pqKeyExchange?.supported}  score ${rep.score}  grade ${rep.grade}`);
      expect(ok, `readiness/v1 report for ${host}`);
    }
    const blocked = await fetch(`${CHECKER}/check?url=${encodeURIComponent("https://169.254.169.254/")}`);
    expect(blocked.status === 403, `checker blocks the cloud metadata address (HTTP ${blocked.status})`);

    console.log("\n== 3. demo: build, serve, headless Chrome with the real checker");
    await run(process.execPath, [path.join(DEMO_DIR, "scripts", "build.mjs")], { cwd: DEMO_DIR });
    if (!existsSync(path.join(ROOT, "node_modules", "puppeteer-core"))) throw new Error("puppeteer-core missing: run npm install at the repo root");
    try {
      await run(process.execPath, [path.join(DEMO_DIR, "scripts", "headless-run.mjs"), "--checker", `${CHECKER}/check`], { cwd: DEMO_DIR });
      expect(true, "headless demo run with the real checker");
    } catch (e) {
      expect(false, `headless demo run: ${e.message}`);
    }

    if (KEEP) {
      console.log(`\nChecker on ${CHECKER}; starting the demo sites (Ctrl+C stops both).`);
      await run(process.execPath, [path.join(DEMO_DIR, "scripts", "serve.mjs")], { cwd: DEMO_DIR });
    }
  } finally {
    stop();
  }
  console.log(failures.length ? `\n${failures.length} end-to-end check(s) failed.` : "\nEnd to end: all passed.");
  process.exit(failures.length ? 1 : 0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
