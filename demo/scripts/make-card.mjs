#!/usr/bin/env node
// Make (or reuse) a site's signing keys and write its signed PQ Agent Card.
//
//   node scripts/make-card.mjs <built-site-dir> --site <id> --base <url> [--classical]
//        [--checker <url>] [--days 30 | --expires 2027-02-01T00:00:00Z]
//   node scripts/make-card.mjs --keys-only            (just create the demo keys)
//
// Keys: $PQAT_KEY_DIR/<id>.json (default demo/.keys/, gitignored, never inside dist/).
// The card binds the SHA-256 of agent-manifest.json and of every network file the
// manifest lists, exactly as they sit on disk (= the bytes the host will serve), so run
// this as the last step before deploy. If the site has offer.source.json, its signed
// offer.json is written too, with the same keys. Card format: docs/ARCHITECTURE.md 2.1.
// Hybrid sites also get an A2A Agent Card at /.well-known/agent-card.json carrying the same
// proof as two A2A AgentCardSignature entries (EdDSA and ML-DSA-65, same kid), and
// .well-known/nsdeploy.json gains pointers to both cards.

import { chmod, mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
import { generateKeys, signCard, signA2ACard, verifyA2ACard, toBase64url, fromBase64url, verifyCard, computeKid } from "@pq-agent-trust/core";
import { KEY_DIR, SITES, CHECKER_URL } from "../sites.config.mjs";

export const CARD_REL = ".well-known/pq-agent-card.json";
export const A2A_CARD_REL = ".well-known/agent-card.json";

/** The kid a site's keys give, without signing anything (for pins made before the cards). */
export async function siteKid(siteId, { keyDir = KEY_DIR, classical = false } = {}) {
  const { keys } = await loadOrCreateKeys(siteId, { keyDir });
  return computeKid(keys.ed25519.publicKey, classical ? undefined : keys.mldsa65.publicKey);
}

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function keysToJson(siteId, keys) {
  return {
    _warning: "SECRET signing keys for the PQ Agent Trust demo. Never commit or publish this file.",
    site: siteId,
    created: new Date().toISOString(),
    ed25519: { publicKey: toBase64url(keys.ed25519.publicKey), secretKey: toBase64url(keys.ed25519.secretKey) },
    mldsa65: { publicKey: toBase64url(keys.mldsa65.publicKey), secretKey: toBase64url(keys.mldsa65.secretKey) },
  };
}

function keysFromJson(json) {
  return {
    ed25519: { publicKey: fromBase64url(json.ed25519.publicKey), secretKey: fromBase64url(json.ed25519.secretKey) },
    mldsa65: { publicKey: fromBase64url(json.mldsa65.publicKey), secretKey: fromBase64url(json.mldsa65.secretKey) },
  };
}

/** Load a site's keys, or create them (mode 0600 in a 0700 folder). */
export async function loadOrCreateKeys(siteId, { keyDir = KEY_DIR } = {}) {
  const file = path.join(keyDir, `${siteId}.json`);
  try {
    const json = JSON.parse(await readFile(file, "utf8"));
    return { keys: keysFromJson(json), file, created: false };
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  await mkdir(keyDir, { recursive: true, mode: 0o700 });
  const keys = generateKeys();
  await writeFile(file, `${JSON.stringify(keysToJson(siteId, keys), null, 2)}\n`, { mode: 0o600 });
  await chmod(file, 0o600);
  return { keys, file, created: true };
}

function cardId(base, network) {
  const url = new URL(base);
  return `urn:pqat:${url.host.replace(":", "_")}:${network}`;
}

/**
 * Sign the card (and offer) for a built site folder.
 * @returns {Promise<{card: object, cardPath: string, offer?: object}>}
 */
export async function makeCard({ siteDir, siteId, base, classical = false, checker = CHECKER_URL, days = 30, expiresAt, keyDir = KEY_DIR, now = Date.now() }) {
  if (!base.endsWith("/")) base = `${base}/`;
  const { keys } = await loadOrCreateKeys(siteId, { keyDir });
  const manifestPath = path.join(siteDir, "agent-manifest.json");
  const manifestBytes = await readFile(manifestPath);
  const manifest = JSON.parse(manifestBytes.toString("utf8"));
  const networks = [];
  for (const entry of manifest.networks || []) {
    const hoconUrl = new URL(entry.hocon, base);
    if (hoconUrl.origin !== new URL(base).origin) throw new Error(`Network ${entry.name}: hocon is on another origin.`);
    const rel = decodeURIComponent(hoconUrl.pathname.slice(new URL(base).pathname.length));
    const bytes = await readFile(path.join(siteDir, rel));
    networks.push({
      name: entry.name,
      front_man: entry.front_man,
      url: new URL(entry.name, base).href,
      hocon: hoconUrl.href,
      sha256: sha256Hex(bytes),
    });
  }
  const first = manifest.networks && manifest.networks[0];
  const id = cardId(base, first ? first.name : "site");
  const expires = expiresAt !== undefined ? Date.parse(new Date(expiresAt).toISOString()) : now + days * 24 * 60 * 60 * 1000;
  const signOpts = { createdAt: now, expiresAt: expires, classicalOnly: classical };

  let offer;
  const offerSource = path.join(siteDir, "offer.source.json");
  try {
    const source = JSON.parse(await readFile(offerSource, "utf8"));
    offer = signCard({ type: "pq-agent-offer/v1", supplier: id, ...source }, keys, signOpts);
    await writeFile(path.join(siteDir, "offer.json"), `${JSON.stringify(offer, null, 2)}\n`);
    await rm(offerSource);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }

  const body = {
    type: "pq-agent-card/v1",
    spec_profile: "worldwide-agentic-web-mvp-0.3",
    id,
    name: (manifest.brand || id).replace(/ Assistant$/, ""),
    description: first ? first.description : "",
    version: "1.0.0",
    provider: { name: "PQ Agent Trust demo (fictional business)", url: base },
    site: { base, manifest: new URL("agent-manifest.json", base).href, manifest_sha256: sha256Hex(manifestBytes) },
    networks,
    endpoints: { static: networks.map((n) => n.url) },
    transport: { checked_by: checker, expect_group: "X25519MLKEM768" },
  };
  if (offer) body.offers = [{ url: new URL("offer.json", base).href }];
  const card = signCard(body, keys, signOpts);
  const check = verifyCard(card, { now, requireHybrid: !classical });
  if (!check.valid) throw new Error(`Freshly signed card does not verify: ${JSON.stringify(check.checks)}`);
  const cardPath = path.join(siteDir, CARD_REL);
  await mkdir(path.dirname(cardPath), { recursive: true });
  await writeFile(cardPath, `${JSON.stringify(card, null, 2)}\n`);

  // A2A interop (A2A spec 1.0 section 8.4): same keys, two JWS signatures over the JCS card.
  let a2a = null;
  if (!classical) {
    const a2aBody = {
      name: body.name,
      description: body.description || body.name,
      version: body.version,
      provider: { organization: body.provider.name, url: body.provider.url },
      // Custom protocol binding (A2A allows open-form values): the network is an open agentic
      // web (nsDeploy) network that a caller loads and runs in its own browser after consent.
      supportedInterfaces: networks.map((n) => ({ url: n.url, protocolBinding: "nsdeploy-network", protocolVersion: "1.0" })),
      capabilities: {},
      defaultInputModes: ["text/plain"],
      defaultOutputModes: ["text/plain"],
      skills: networks.map((n) => ({ id: n.name, name: n.name, description: (manifest.networks.find((e) => e.name === n.name) || {}).description || n.name, tags: ["pq-agent-trust"] })),
    };
    a2a = signA2ACard(a2aBody, keys);
    const a2aCheck = verifyA2ACard(a2a, { trustedKids: [card.keys.kid] });
    if (!a2aCheck.valid) throw new Error(`Freshly signed A2A card does not verify: ${a2aCheck.detail}`);
    await writeFile(path.join(siteDir, A2A_CARD_REL), `${JSON.stringify(a2a, null, 2)}\n`);
  }
  // Discovery pointers in the reference build's .well-known/nsdeploy.json (not hash-bound).
  const nsdeployPath = path.join(siteDir, ".well-known", "nsdeploy.json");
  try {
    const ns = JSON.parse(await readFile(nsdeployPath, "utf8"));
    ns.pq_agent_card = new URL(CARD_REL, base).href;
    if (a2a) ns.a2a_agent_card = new URL(A2A_CARD_REL, base).href;
    else delete ns.a2a_agent_card;
    await writeFile(nsdeployPath, `${JSON.stringify(ns, null, 2)}\n`);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  return { card, cardPath, offer, a2a };
}

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--classical" || a === "--keys-only") args[a.slice(2)] = true;
    else if (a.startsWith("--")) args[a.slice(2)] = argv[++i];
    else args._.push(a);
  }
  return args;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args["keys-only"]) {
    for (const id of Object.keys(SITES)) {
      const { file, created } = await loadOrCreateKeys(id);
      console.log(`${created ? "created" : "kept   "} ${file}`);
    }
    return;
  }
  const siteDir = args._[0];
  if (!siteDir || !args.site || !args.base) {
    console.error("Usage: make-card.mjs <built-site-dir> --site <id> --base <url> [--classical] [--checker <url>] [--days 30 | --expires <ISO>]");
    process.exit(2);
  }
  await stat(path.join(siteDir, "agent-manifest.json"));
  const { card, cardPath } = await makeCard({
    siteDir,
    siteId: args.site,
    base: args.base,
    classical: !!args.classical,
    checker: args.checker || CHECKER_URL,
    days: args.days ? Number(args.days) : 30,
    expiresAt: args.expires || undefined,
  });
  console.log(`wrote ${cardPath} (${card.proof.alg}, kid ${card.keys.kid}, expires ${card.proof.expires})`);
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  main().catch((error) => {
    console.error(error.message);
    process.exit(1);
  });
}
