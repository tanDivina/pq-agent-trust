#!/usr/bin/env node
// Build the four demo sites into dist/<id>/, each a complete static open agentic website:
//   1. bundle src/pqat.js (packages/core + verifier + UI) with esbuild
//   2. copy the site files, the shared files and the reference runtime (unchanged)
//   3. swap the local base URLs for the configured ones (sites.config.mjs)
//   4. build and check each network with the skill's build_network.mjs
//   5. sign each card (make-card.mjs), then apply the documented forgery to the tampered peer
//      (edit the network file and re-sign the card with throwaway attacker keys)
// Suppliers are built first, so the buyer's manifest can pin their key ids.
//
// Card expiry: every card, offer and A2A card expires at PQAT_CARD_EXPIRES (ISO 8601 UTC,
// default 2027-02-01T00:00:00Z) so a deploy made weeks before judging (Jan 11 to 18 2027)
// still verifies. The build fails if a card would expire before 2027-01-25, unless
// PQAT_ALLOW_SHORT_EXPIRY=1 or that date has passed. Verifiers refuse more than 90 days of
// validity, so build again if you build before Nov 3 2026 or deploy after Feb 1 2027.

import { cp, mkdir, readFile, readdir, rm, writeFile, stat } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { build as esbuild } from "esbuild";
import { CHECKER_URL, DEMO_DIR, DIST_DIR, SITES, SOURCE_BASES } from "../sites.config.mjs";
import { makeCard, siteKid } from "./make-card.mjs";
import { forgeSite } from "./make-forged.mjs";

const run = promisify(execFile);
const SKILL = path.join(DEMO_DIR, "vendor", "agentify-website");
const SITES_SRC = path.join(DEMO_DIR, "sites");
const TEXT_EXT = new Set([".html", ".json", ".hocon", ".js", ".css", ".tpl", ".svg"]);
const quiet = process.argv.includes("--quiet");
const DAY_MS = 24 * 60 * 60 * 1000;
const JUDGING_SAFE_UNTIL = Date.parse("2027-01-25T00:00:00Z");
const REPO_URL = "https://github.com/tanDivina/pq-agent-trust";
/** Host link folders (vercel link) and their .gitignore live in dist/<site>/ and survive a rebuild. */
const KEEP_IN_DIST = [".vercel", ".gitignore"];

/** One expiry for every card in this build (see the header). */
export function cardExpiry(now = Date.now(), env = process.env) {
  const configured = env.PQAT_CARD_EXPIRES || "2027-02-01T00:00:00Z";
  let expires = Date.parse(configured);
  if (!Number.isFinite(expires)) throw new Error(`PQAT_CARD_EXPIRES is not a date: ${configured}`);
  // Local builds after the default date: fall back to 30 days, still under the 90-day limit.
  if (!env.PQAT_CARD_EXPIRES && expires <= now + DAY_MS) expires = now + 30 * DAY_MS;
  if (expires - now > 90 * DAY_MS) throw new Error(`Cards would be valid ${Math.round((expires - now) / DAY_MS)} days; verifiers refuse more than 90. Set PQAT_CARD_EXPIRES closer.`);
  if (expires < JUDGING_SAFE_UNTIL && now < JUDGING_SAFE_UNTIL && env.PQAT_ALLOW_SHORT_EXPIRY !== "1") {
    throw new Error(`Cards would expire ${new Date(expires).toISOString()}, before judging ends (2027-01-25). Set PQAT_CARD_EXPIRES later, or PQAT_ALLOW_SHORT_EXPIRY=1 for a throwaway build.`);
  }
  return expires;
}

/** Host files that must never be served: Dorien's global rule, one per deployed folder. */
const VERCELIGNORE = [
  "# Written by demo/scripts/build.mjs. Never deploy scripts, env files or keys.",
  "*.py", "*.sh", "*.command", "*.bat", ".env*", ".keys/", "*.key.json", "*.pem", "*secret*", "keys/", "scripts/", "",
].join("\n");

function log(...args) {
  if (!quiet) console.log(...args);
}

function origin(base) {
  return new URL(base).origin;
}

/** Replace the local default base URLs (and origins) with the configured ones. */
function swapBases(text) {
  let out = text;
  for (const [id, local] of Object.entries(SOURCE_BASES)) {
    const target = SITES[id].base;
    if (target === local) continue;
    out = out.split(local).join(target).split(origin(local)).join(origin(target));
  }
  return out;
}

function fill(text, values) {
  return text.replace(/%%([A-Z_]+)%%/g, (m, key) => {
    if (!(key in values)) throw new Error(`No value for ${m}`);
    return values[key];
  });
}

async function walk(dir) {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...(await walk(full)));
    else out.push(full);
  }
  return out;
}

/** Copy a source folder into a site, filling %%...%% templates and swapping base URLs. */
async function copyTree(src, dest, values, { rename = {} } = {}) {
  for (const file of await walk(src)) {
    const rel = path.relative(src, file);
    if (rel === "suppliers.json") continue;
    let target = rename[rel] || rel.replace(/\.tpl$/, "");
    target = fill(target, values);
    const destFile = path.join(dest, target);
    await mkdir(path.dirname(destFile), { recursive: true });
    if (TEXT_EXT.has(path.extname(file))) {
      const text = await readFile(file, "utf8");
      await writeFile(destFile, swapBases(fill(text, values)));
    } else {
      await cp(file, destFile);
    }
  }
}

async function buildNetwork(siteDir, network) {
  const script = path.join(SKILL, "scripts", "build_network.mjs");
  const hocon = path.join(siteDir, `${network}.hocon`);
  const manifest = path.join(siteDir, "agent-manifest.json");
  const opts = { cwd: siteDir, maxBuffer: 8 * 1024 * 1024 };
  await run(process.execPath, [script, hocon, "--manifest", manifest], opts);
  const { stdout, stderr } = await run(process.execPath, [script, hocon, "--manifest", manifest, "--check"], opts);
  const output = `${stdout}${stderr}`;
  const warnings = output.split("\n").filter((line) => /warning/i.test(line));
  return { output, warnings };
}

function vercelJson() {
  const cors = [{ key: "Access-Control-Allow-Origin", value: "*" }];
  const json = [{ key: "Content-Type", value: "application/json; charset=utf-8" }];
  return {
    $schema: "https://openapi.vercel.sh/vercel.json",
    cleanUrls: false,
    headers: [
      { source: "/agent-manifest.json", headers: [...cors, ...json] },
      { source: "/(.*)\\.network\\.json", headers: [...cors, ...json] },
      { source: "/links.json", headers: [...cors, ...json] },
      { source: "/agent-mcp.json", headers: [...cors, ...json] },
      { source: "/offer.json", headers: [...cors, ...json] },
      { source: "/.well-known/(.*)", headers: [...cors, ...json] },
      { source: "/bridge/(.*)", headers: cors },
      { source: "/js/(.*)", headers: cors },
      { source: "/runtime/(.*)", headers: cors },
    ],
  };
}

async function writeSiteExtras(siteDir, config) {
  await writeFile(path.join(siteDir, "js", "pqat-config.json"), `${JSON.stringify(config, null, 2)}\n`);
  await writeFile(path.join(siteDir, "vercel.json"), `${JSON.stringify(vercelJson(), null, 2)}\n`);
  await writeFile(path.join(siteDir, ".vercelignore"), VERCELIGNORE);
}

/**
 * A rebuild wipes dist/, which used to delete each site's .vercel link (project id) too, so
 * the next deploy would have asked to link again. Move those folders aside and put them back.
 * They hold project and org ids only, no secrets, and Vercel never uploads them.
 */
async function stashHostLinks() {
  const stash = path.join(DEMO_DIR, ".dist-links");
  await rm(stash, { recursive: true, force: true });
  const kept = [];
  for (const id of Object.keys(SITES)) {
    for (const name of KEEP_IN_DIST) {
      const from = path.join(DIST_DIR, id, name);
      try {
        await stat(from);
      } catch {
        continue;
      }
      const to = path.join(stash, id, name);
      await mkdir(path.dirname(to), { recursive: true });
      await cp(from, to, { recursive: true });
      kept.push({ id, name, to });
    }
  }
  return { stash, kept };
}

async function restoreHostLinks({ stash, kept }) {
  for (const { id, name, to } of kept) {
    const back = path.join(DIST_DIR, id, name);
    await mkdir(path.dirname(back), { recursive: true });
    await cp(to, back, { recursive: true });
  }
  await rm(stash, { recursive: true, force: true });
}

async function main() {
  const kept = await stashHostLinks();
  await rm(DIST_DIR, { recursive: true, force: true });
  await mkdir(DIST_DIR, { recursive: true });
  await restoreHostLinks(kept);

  // 1. Browser bundle.
  const bundlePath = path.join(DIST_DIR, ".bundle", "pqat.js");
  const result = await esbuild({
    entryPoints: [path.join(DEMO_DIR, "src", "pqat.js")],
    bundle: true,
    format: "esm",
    platform: "browser",
    target: ["es2022"],
    minify: true,
    legalComments: "eof",
    outfile: bundlePath,
    metafile: true,
    // Resolve packages/web from source (its "source" export condition) so packages/core is
    // bundled once, not once more inside packages/web's prebuilt dist bundle.
    conditions: ["source"],
    logLevel: "silent",
  });
  const bytes = (await stat(bundlePath)).size;
  log(`bundle  js/pqat.js ${(bytes / 1024).toFixed(1)} KB (${Object.keys(result.metafile.inputs).length} inputs)`);

  const suppliers = JSON.parse(await readFile(path.join(SITES_SRC, "supplier", "suppliers.json"), "utf8"));
  const examples = [];
  for (const id of ["isla", "quick", "oldmill"]) {
    examples.push({ label: suppliers[id].short, url: `${SITES[id].base}${suppliers[id].network}` });
  }
  examples.push({ label: "This site", url: SITES.buyer.base });
  // Pins: each supplier's real kid, known from its keys before anything is signed. The buyer
  // manifest pins the same kids; the check page and supplier badges read them from here.
  const pins = {};
  for (const id of ["isla", "quick", "oldmill"]) {
    pins[new URL(SITES[id].base).host] = [await siteKid(id, { classical: SITES[id].trust === "classical" })];
  }
  const expiresAt = cardExpiry();
  // What was done to each demo supplier, for the home page's verdict board. The verdicts
  // themselves are never written here: the page works them out live.
  const scenarios = {};
  for (const id of ["isla", "quick", "oldmill"]) {
    const data = suppliers[id];
    scenarios[new URL(SITES[id].base).host] = {
      id,
      role: data.role,
      setup: data.setup,
      page: SITES[id].base,
      network_url: `${SITES[id].base}${data.network}`,
      network_file: `${SITES[id].base}${data.network}.network.json`,
      card: new URL(".well-known/pq-agent-card.json", SITES[id].base).href,
      ...(data.tamper ? { injected_line: data.tamper.injected_line } : {}),
    };
  }
  const siteConfig = { checker: CHECKER_URL, checkerInGuard: false, repo: REPO_URL, examples, pins, scenarios };
  const summary = { built: new Date().toISOString(), cardsExpire: new Date(expiresAt).toISOString(), sites: {} };

  // 2-5. Suppliers.
  const peerCards = {};
  for (const id of ["isla", "quick", "oldmill"]) {
    const site = SITES[id];
    const data = suppliers[id];
    const dir = path.join(DIST_DIR, id);
    const trustShort = { hybrid: "signed with Ed25519 and ML-DSA-65", tampered: "signed, then tampered with (demo attack)", classical: "signed with Ed25519 only" }[site.trust];
    const trustLine = {
      hybrid: "Signed with a hybrid signature: Ed25519 and ML-DSA-65 (FIPS 204). Buyer agents can check it before they talk to us.",
      tampered: data.tamper ? data.tamper.why : "",
      classical: "Signed with Ed25519 only, a classical signature that a large quantum computer could forge. A buyer that requires post-quantum refuses us.",
    }[site.trust];
    const values = {
      NAME: data.name,
      NETWORK: data.network,
      COLOR: data.color,
      TAGLINE: data.tagline,
      STORY: data.story,
      TRUST_SHORT: trustShort,
      TRUST_LINE: trustLine,
      BUYER_URL: SITES.buyer.base,
    };
    await copyTree(path.join(SITES_SRC, "shared"), dir, values);
    await copyTree(path.join(SITES_SRC, "supplier"), dir, values, { rename: { "supplier.hocon.tpl": `${data.network}.hocon` } });
    await cp(path.join(SKILL, "runtime"), path.join(dir, "runtime"), { recursive: true });
    await cp(bundlePath, path.join(dir, "js", "pqat.js"));
    await writeFile(
      path.join(dir, "offer.source.json"),
      `${JSON.stringify({ ...data.offer, note: "Demo data for a fictional business. Not a real offer." }, null, 2)}\n`,
    );
    await writeSiteExtras(dir, siteConfig);
    const net = await buildNetwork(dir, data.network);
    const { card } = await makeCard({ siteDir: dir, siteId: id, base: site.base, classical: site.trust === "classical", expiresAt });
    let forged = null;
    if (site.trust === "tampered") forged = await forgeSite(dir, data.tamper.injected_line, { mode: "resign" });
    peerCards[id] = card;
    if (pins[new URL(site.base).host][0] !== card.keys.kid) throw new Error(`Pin for ${id} does not match its signed card.`);
    summary.sites[id] = { base: site.base, port: site.port, dir, network: data.network, trust: site.trust, kid: card.keys.kid, alg: card.proof.alg, expires: card.proof.expires, warnings: net.warnings, forged: forged ? { mode: forged.mode, servedKid: forged.newKid } : false };
    log(`site    ${id.padEnd(8)} ${site.base}${data.network}  card ${card.proof.alg} kid ${card.keys.kid.slice(0, 10)}...${forged ? `  (tampered and re-signed by attacker kid ${forged.newKid.slice(0, 10)}...)` : ""}`);
    for (const w of net.warnings) log(`        ${w}`);
  }

  // Buyer.
  {
    const site = SITES.buyer;
    const dir = path.join(DIST_DIR, "buyer");
    await copyTree(path.join(SITES_SRC, "shared"), dir, {});
    await copyTree(path.join(SITES_SRC, "buyer"), dir, {});
    await cp(path.join(SKILL, "runtime"), path.join(dir, "runtime"), { recursive: true });
    await cp(bundlePath, path.join(dir, "js", "pqat.js"));
    await writeSiteExtras(dir, siteConfig);
    // Peers, origins and pins come from the config and the cards just signed.
    const manifestPath = path.join(dir, "agent-manifest.json");
    const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
    manifest.allowed_peers = ["isla", "quick", "oldmill"].map((id) => origin(SITES[id].base));
    manifest.pq_trust.peers = {};
    for (const id of ["isla", "quick", "oldmill"]) {
      const base = SITES[id].base;
      manifest.pq_trust.peers[new URL(base).host] = {
        label: suppliers[id].name,
        card: new URL(".well-known/pq-agent-card.json", base).href,
        kids: [peerCards[id].keys.kid],
        networks: [suppliers[id].network],
      };
    }
    await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
    const net = await buildNetwork(dir, "cayo_cacao_buyer");
    const { card } = await makeCard({ siteDir: dir, siteId: "buyer", base: site.base, expiresAt });
    summary.sites.buyer = { base: site.base, port: site.port, dir, network: "cayo_cacao_buyer", trust: "hybrid", kid: card.keys.kid, alg: card.proof.alg, expires: card.proof.expires, warnings: net.warnings };
    log(`site    buyer    ${site.base}  card ${card.proof.alg} kid ${card.keys.kid.slice(0, 10)}...`);
    for (const w of net.warnings) log(`        ${w}`);
  }

  // Fail loudly if any card would lapse during judging (see cardExpiry).
  for (const [id, s] of Object.entries(summary.sites)) {
    if (Date.parse(s.expires) !== expiresAt) throw new Error(`Card for ${id} expires ${s.expires}, expected ${new Date(expiresAt).toISOString()}.`);
  }
  await rm(path.join(DIST_DIR, ".bundle"), { recursive: true, force: true });
  await writeFile(path.join(DIST_DIR, "sites.json"), `${JSON.stringify(summary, null, 2)}\n`);
  log(`done    dist/ (serve with: npm run serve)`);
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  main().catch((error) => {
    console.error(error.stderr || error.stdout || error.message);
    process.exit(1);
  });
}
