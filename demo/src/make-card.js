// Self-serve card maker (the buyer site's make-card.html). DOM-free, so the same code runs
// in the browser page and in the node tests.
//
// What it does, all in the visitor's own tab:
//   1. readSite: GET <base>/agent-manifest.json and every network file it lists
//      (credentials omitted, size capped), with plain errors for CORS, 404, HTML fallback,
//      bad JSON and oversized files.
//   2. generateKeys from packages/core (Ed25519 + ML-DSA-65, browser CSPRNG).
//   3. makeSiteCard: the same card body the demo build writes (demo/scripts/make-card.mjs),
//      signed with signCard. The card binds the SHA-256 of agent-manifest.json and of each
//      network file, so the manifest it binds must be the exact bytes the site will serve.
//      That is why addPointer returns new manifest text: the card is signed over that text,
//      and the visitor uploads it together with the card.
//   4. verifyInMemory: run the real packages/web verifier against the files in memory,
//      with the new kid pinned, before anything is downloaded.
//
// Private keys only ever live in the object the caller holds. Nothing here stores, logs or
// sends them anywhere.

import { generateKeys, signCard, computeKid, toBase64url, fromBase64url } from "@pq-agent-trust/core";
import { verifyPeer as webVerifyPeer, sha256Hex, isAllowedUrl, FILE_MAX_BYTES } from "@pq-agent-trust/web/verify";

export { generateKeys };

export const CARD_REL = ".well-known/pq-agent-card.json";
export const POINTER = `./${CARD_REL}`;
/** Verifiers refuse a card whose expires minus created is more than 90 days (packages/core). */
export const MAX_DAYS = 90;
export const DEFAULT_DAYS = 90;
export const KEY_FILE_TYPE = "pq-agent-trust/signing-keys/v1";
const DAY_MS = 24 * 60 * 60 * 1000;
const TIMEOUT_MS = 8000;

/** An error with a kind the page can explain: cors, missing, html, json, too-large, http, url, timeout. */
export class SiteError extends Error {
  constructor(kind, message, url) {
    super(message);
    this.kind = kind;
    this.url = url;
  }
}

/**
 * Turn what the visitor typed into the folder that holds agent-manifest.json.
 * "https://user.github.io/project" and ".../project/agent-manifest.json" both give
 * "https://user.github.io/project/". A last segment with a dot (index.html) is dropped.
 */
export function parseSiteUrl(raw) {
  let text = String(raw || "").trim();
  if (!text) throw new SiteError("url", "Enter your site's address, for example https://you.github.io/project/.");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) text = `https://${text}`;
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new SiteError("url", `"${raw}" is not a web address.`);
  }
  url.hash = "";
  url.search = "";
  if (!isAllowedUrl(url)) throw new SiteError("url", "The address must start with https:// (agents only trust cards served over https).");
  let path = url.pathname;
  if (!path.endsWith("/")) {
    const last = path.slice(path.lastIndexOf("/") + 1);
    path = last.includes(".") ? path.slice(0, path.lastIndexOf("/") + 1) : `${path}/`;
  }
  return `${url.origin}${path}`;
}

/** Where everything goes for a site base. */
export function placement(siteBase) {
  const base = new URL(siteBase);
  const subPath = base.pathname !== "/";
  return {
    siteBase: base.href,
    host: base.host,
    subPath,
    manifestUrl: new URL("agent-manifest.json", base).href,
    cardUrl: new URL(CARD_REL, base).href,
    /** Path of the card on the server, as the visitor sees it in their host's file list. */
    cardPath: `${base.pathname}${CARD_REL}`,
    folder: base.pathname,
  };
}

async function getFile(url, { fetchImpl, max = FILE_MAX_BYTES, label }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  let res;
  try {
    res = await fetchImpl(url, { method: "GET", credentials: "omit", redirect: "follow", referrerPolicy: "no-referrer", signal: controller.signal });
  } catch {
    clearTimeout(timer);
    if (controller.signal.aborted) throw new SiteError("timeout", `${label} did not answer within ${TIMEOUT_MS / 1000} seconds.`, url);
    throw new SiteError("cors", `${label} could not be read from this page. Either the address is wrong, the site is offline, or it does not allow cross-origin reads (CORS). Agent files need the header Access-Control-Allow-Origin: * (GitHub Pages, Netlify and Vercel defaults are fine).`, url);
  }
  clearTimeout(timer);
  if (res.status === 404 || res.status === 410) throw new SiteError("missing", `${label} was not found (HTTP ${res.status}) at ${url}.`, url);
  if (!res.ok) throw new SiteError("http", `${label} answered HTTP ${res.status} at ${url}.`, url);
  if (typeof res.url === "string" && res.url && new URL(res.url).host !== new URL(url).host) {
    throw new SiteError("http", `${label} redirected to another host (${new URL(res.url).host}). Agents only accept files from the site's own host.`, url);
  }
  const declared = Number(res.headers?.get?.("content-length"));
  if (Number.isFinite(declared) && declared > max) throw new SiteError("too-large", `${label} is ${declared} bytes; the limit is ${max} bytes.`, url);
  const bytes = new Uint8Array(await res.arrayBuffer());
  if (bytes.length > max) throw new SiteError("too-large", `${label} is ${bytes.length} bytes; the limit is ${max} bytes.`, url);
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new SiteError("json", `${label} is not UTF-8 text.`, url);
  }
  if (/^\s*</.test(text)) {
    throw new SiteError("html", `${label} came back as a web page, not JSON. Many hosts send their home page for a file that does not exist, so check that the file is uploaded at ${url}.`, url);
  }
  let json;
  try {
    json = JSON.parse(text);
  } catch (error) {
    throw new SiteError("json", `${label} is not valid JSON (${error.message}).`, url);
  }
  return { url, bytes, text, json, size: bytes.length, sha256: sha256Hex(bytes) };
}

/**
 * Fetch the manifest and every network file it lists. Throws SiteError for the manifest;
 * network problems are collected in `problems` so the visitor sees all of them at once.
 * @returns {Promise<{siteBase, manifest, networks, problems}>}
 */
export async function readSite(siteBase, { fetchImpl = globalThis.fetch?.bind(globalThis) } = {}) {
  const where = placement(siteBase);
  const manifest = await getFile(where.manifestUrl, { fetchImpl, label: "agent-manifest.json" });
  const list = Array.isArray(manifest.json?.networks) ? manifest.json.networks : null;
  const problems = [];
  if (!list || !list.length) problems.push({ kind: "manifest", message: "The manifest has no \"networks\" list, so there is no agent to sign for." });
  const networks = [];
  for (const entry of list || []) {
    const name = entry && typeof entry.name === "string" ? entry.name : "";
    if (!name || typeof entry.hocon !== "string") {
      problems.push({ kind: "manifest", message: `A network entry has no name or no "hocon" file path (${JSON.stringify(entry).slice(0, 80)}).` });
      continue;
    }
    let url;
    try {
      url = new URL(entry.hocon, where.manifestUrl);
    } catch {
      problems.push({ kind: "manifest", name, message: `Network ${name}: "${entry.hocon}" is not a usable file path.` });
      continue;
    }
    if (url.origin !== new URL(where.siteBase).origin) {
      problems.push({ kind: "manifest", name, message: `Network ${name} points to ${url.origin}. A card can only bind files on your own site.` });
      continue;
    }
    try {
      const file = await getFile(url.href, { fetchImpl, label: `Network file for ${name}` });
      networks.push({ name, front_man: entry.front_man, description: entry.description, hocon: url.href, ...file });
    } catch (error) {
      problems.push({ kind: error.kind || "error", name, url: url.href, message: error.message });
    }
  }
  return { siteBase: where.siteBase, manifest, networks, problems };
}

/** "ok" when pq_trust.card already points at the card's standard place, "missing", or "other". */
export function pointerState(manifestJson, siteBase) {
  const value = manifestJson?.pq_trust?.card;
  if (typeof value !== "string") return "missing";
  try {
    return new URL(value, siteBase).href === placement(siteBase).cardUrl ? "ok" : "other";
  } catch {
    return "other";
  }
}

/**
 * The manifest with pq_trust.card set to "./.well-known/pq-agent-card.json" (other pq_trust
 * fields are kept). Keeps the file's indentation style. Returns the exact text to upload:
 * the card is signed over these bytes.
 */
export function addPointer(manifestText) {
  const json = JSON.parse(manifestText);
  const pq = json.pq_trust && typeof json.pq_trust === "object" && !Array.isArray(json.pq_trust) ? json.pq_trust : {};
  json.pq_trust = { version: 1, ...pq, card: POINTER };
  const indent = /\n(\t| +)"/.exec(manifestText);
  return `${JSON.stringify(json, null, indent ? indent[1] : 2)}\n`;
}

/** The snippet a visitor can paste into agent-manifest.json by hand. */
export function pointerSnippet() {
  return `"pq_trust": {\n  "version": 1,\n  "card": "${POINTER}"\n}`;
}

function cardId(siteBase, network) {
  const url = new URL(siteBase);
  const path = url.pathname.replace(/^\/|\/$/g, "").replace(/\//g, ":");
  return `urn:pqat:${url.host.replace(":", "_")}${path ? `:${path}` : ""}:${network}`;
}

/**
 * The unsigned card body, in the same format as demo/scripts/make-card.mjs.
 * @param {{siteBase: string, manifestBytes: Uint8Array, manifest: object, networks: {name, front_man?, hocon, bytes}[],
 *          providerName?: string, checker?: string}} input
 */
export function buildCardBody({ siteBase, manifestBytes, manifest, networks, providerName, checker }) {
  const base = placement(siteBase).siteBase;
  const first = (manifest.networks || [])[0];
  const id = cardId(base, first ? first.name : "site");
  const name = String(manifest.brand || id).replace(/ Assistant$/, "");
  const nets = networks.map((n) => ({
    name: n.name,
    ...(typeof n.front_man === "string" ? { front_man: n.front_man } : {}),
    url: new URL(n.name, base).href,
    hocon: n.hocon,
    sha256: sha256Hex(n.bytes),
  }));
  const body = {
    type: "pq-agent-card/v1",
    spec_profile: "worldwide-agentic-web-mvp-0.3",
    id,
    name,
    description: first && typeof first.description === "string" ? first.description : "",
    version: "1.0.0",
    provider: { name: providerName || name, url: base },
    site: { base, manifest: new URL("agent-manifest.json", base).href, manifest_sha256: sha256Hex(manifestBytes) },
    networks: nets,
    endpoints: { static: nets.map((n) => n.url) },
  };
  if (checker) body.transport = { checked_by: checker, expect_group: "X25519MLKEM768" };
  else body.transport = { expect_group: "X25519MLKEM768" };
  return body;
}

/** Clamp the visitor's expiry choice to 1..90 days. */
export function clampDays(days) {
  const n = Math.round(Number(days));
  if (!Number.isFinite(n) || n < 1) return 1;
  return Math.min(n, MAX_DAYS);
}

/**
 * Build and sign the card.
 * @param {{siteBase, manifestBytes, manifest, networks, keys, days?, now?, providerName?, checker?}} input
 */
export function makeSiteCard({ keys, days = DEFAULT_DAYS, now = Date.now(), ...input }) {
  const body = buildCardBody(input);
  return signCard(body, keys, { createdAt: now, expiresAt: now + clampDays(days) * DAY_MS });
}

/**
 * Run the real verifier (packages/web verifyPeer) against in-memory files, with the card's
 * own kid pinned, exactly as a partner who pinned this key would.
 * @param {{card: object, siteBase: string, manifestBytes: Uint8Array, networks: {hocon: string, bytes: Uint8Array}[], now?, cardUrl?: string}} input
 */
export async function verifyInMemory({ card, siteBase, manifestBytes, networks, now, cardUrl }) {
  const where = placement(siteBase);
  const files = new Map();
  files.set(where.manifestUrl, manifestBytes);
  for (const n of networks) files.set(n.hocon, n.bytes);
  const url = cardUrl || where.cardUrl;
  files.set(url, new TextEncoder().encode(JSON.stringify(card, null, 2)));
  const fetchImpl = async (u) => {
    const bytes = files.get(String(u));
    if (!bytes) return new Response("Not found", { status: 404 });
    return new Response(bytes, { status: 200, headers: { "Content-Type": "application/json" } });
  };
  return webVerifyPeer({
    host: where.host,
    cardUrl: url,
    kids: [card.keys.kid],
    policy: { require: "pq-hybrid", on_missing_card: "refuse" },
    now,
    fetch: fetchImpl,
  });
}

/** The key id (kid) a key set gives: what partners pin. */
export function kidOf(keys) {
  return computeKid(keys.ed25519.publicKey, keys.mldsa65.publicKey);
}

/** The private key file (JSON). Same key fields as demo/.keys/<site>.json. */
export function keysToFile(keys, siteBase, now = Date.now()) {
  return `${JSON.stringify({
    _warning: "SECRET signing keys for your PQ Agent Card. Keep this file private. Never upload or publish it.",
    type: KEY_FILE_TYPE,
    site: siteBase,
    kid: computeKid(keys.ed25519.publicKey, keys.mldsa65.publicKey),
    created: new Date(now).toISOString(),
    ed25519: { publicKey: toBase64url(keys.ed25519.publicKey), secretKey: toBase64url(keys.ed25519.secretKey) },
    mldsa65: { publicKey: toBase64url(keys.mldsa65.publicKey), secretKey: toBase64url(keys.mldsa65.secretKey) },
  }, null, 2)}\n`;
}

/** Read a key file back. Checks that the stored kid still matches the public keys. */
export function keysFromFile(text) {
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error("That file is not a key file (not JSON).");
  }
  if (!json || !json.ed25519 || !json.mldsa65 || typeof json.ed25519.secretKey !== "string" || typeof json.mldsa65.secretKey !== "string") {
    throw new Error("That file is not a key file: it has no Ed25519 and ML-DSA-65 secret keys.");
  }
  let keys;
  try {
    keys = {
      ed25519: { publicKey: fromBase64url(json.ed25519.publicKey), secretKey: fromBase64url(json.ed25519.secretKey) },
      mldsa65: { publicKey: fromBase64url(json.mldsa65.publicKey), secretKey: fromBase64url(json.mldsa65.secretKey) },
    };
  } catch {
    throw new Error("The key file is damaged (a key is not valid base64url).");
  }
  const kid = computeKid(keys.ed25519.publicKey, keys.mldsa65.publicKey);
  if (json.kid && json.kid !== kid) throw new Error("The key file is damaged: its kid does not match its keys.");
  return { keys, kid, site: typeof json.site === "string" ? json.site : null };
}

/** Download name for the key file: matches the *.key.json ignore rule in this repo's .gitignore and .vercelignore. */
export function keyFileName(siteBase) {
  const url = new URL(siteBase);
  const slug = `${url.host}${url.pathname}`.replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "").toLowerCase();
  return `${slug || "site"}-pq-signing.key.json`;
}
