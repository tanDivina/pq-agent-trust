#!/usr/bin/env node
// Build the four demo sites into dist/<id>/, each a complete static open agentic website:
//   1. bundle src/pqat.js (packages/core + verifier + UI) with esbuild
//   2. copy the site files, the shared files and the reference runtime (unchanged)
//   3. swap the local base URLs for the configured ones (sites.config.mjs)
//   4. build and check each network with the skill's build_network.mjs
//   5. sign each card (make-card.mjs), then apply the documented forgery to the tampered peer
// Suppliers are built first, so the buyer's manifest can pin their key ids.

import { cp, mkdir, readFile, readdir, rm, writeFile, stat } from "node:fs/promises";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { build as esbuild } from "esbuild";
import { CHECKER_URL, DEMO_DIR, DIST_DIR, SITES, SOURCE_BASES } from "../sites.config.mjs";
import { makeCard } from "./make-card.mjs";
import { forgeSite } from "./make-forged.mjs";

const run = promisify(execFile);
const SKILL = path.join(DEMO_DIR, "vendor", "agentify-website");
const SITES_SRC = path.join(DEMO_DIR, "sites");
const TEXT_EXT = new Set([".html", ".json", ".hocon", ".js", ".css", ".tpl", ".svg"]);
const quiet = process.argv.includes("--quiet");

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
}

async function main() {
  await rm(DIST_DIR, { recursive: true, force: true });
  await mkdir(DIST_DIR, { recursive: true });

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
  const siteConfig = { checker: CHECKER_URL, checkerInGuard: false, examples };
  const summary = { built: new Date().toISOString(), sites: {} };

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
    const { card } = await makeCard({ siteDir: dir, siteId: id, base: site.base, classical: site.trust === "classical" });
    let forged = null;
    if (site.trust === "tampered") forged = await forgeSite(dir, data.tamper.injected_line);
    peerCards[id] = card;
    summary.sites[id] = { base: site.base, port: site.port, dir, network: data.network, trust: site.trust, kid: card.keys.kid, alg: card.proof.alg, expires: card.proof.expires, warnings: net.warnings, forged: !!forged };
    log(`site    ${id.padEnd(8)} ${site.base}${data.network}  card ${card.proof.alg} kid ${card.keys.kid.slice(0, 10)}...${forged ? "  (tampered after signing)" : ""}`);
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
    const { card } = await makeCard({ siteDir: dir, siteId: "buyer", base: site.base });
    summary.sites.buyer = { base: site.base, port: site.port, dir, network: "cayo_cacao_buyer", trust: "hybrid", kid: card.keys.kid, alg: card.proof.alg, expires: card.proof.expires, warnings: net.warnings };
    log(`site    buyer    ${site.base}  card ${card.proof.alg} kid ${card.keys.kid.slice(0, 10)}...`);
    for (const w of net.warnings) log(`        ${w}`);
  }

  await rm(path.join(DIST_DIR, ".bundle"), { recursive: true, force: true });
  await writeFile(path.join(DIST_DIR, "sites.json"), `${JSON.stringify(summary, null, 2)}\n`);
  log(`done    dist/ (serve with: npm run serve)`);
}

main().catch((error) => {
  console.error(error.stderr || error.stdout || error.message);
  process.exit(1);
});
