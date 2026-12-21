// Demo adapter over @pq-agent-trust/web (docs/ARCHITECTURE.md section 3).
//
// The verification itself (card fetch, both signatures via packages/core, pins, origin
// binding, manifest and network sha256 bindings, optional transport check) is done by
// verifyPeer from packages/web. This file only adds what the demo pages need on top:
//   - the demo's option names (networkName, pinnedKids, siteBase, fetchImpl, onStep)
//   - card discovery through the manifest's pq_trust.card pointer when a site base is known
//   - fetchPublic (offers, manifests) and fetchReadiness (check page) helpers
//
// verifyPeer({ host, cardUrl?, networkName?, siteBase?, policy, pinnedKids?, pinStore?, now?, checker?, fetchImpl?, onStep? })
//   -> Promise<PeerVerdict>   (shape: packages/web README, SPEC.md contract notes "web")

import { verifyPeer as webVerifyPeer, sha256Hex as webSha256Hex, CARD_PATH as WEB_CARD_PATH } from "@pq-agent-trust/web/verify";

export const CARD_PATH = WEB_CARD_PATH.replace(/^\//, "");
const MAX_BYTES = 64 * 1024;
const TIMEOUT_MS = 5000;
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Default policy from ARCHITECTURE.md 2.2 (the demo re-verifies on every call). */
export const DEFAULT_POLICY = Object.freeze({
  require: "pq-hybrid",
  on_missing_card: "refuse",
  reverify: "every-call",
});

/** The scheme to use for a bare host: https, except plain http on loopback for local runs. */
export function schemeFor(host) {
  const name = String(host).replace(/:\d+$/, "");
  return LOOPBACK.has(name) ? "http:" : "https:";
}

/** Lowercase hex SHA-256 of bytes or a string (UTF-8). */
export function sha256Hex(data) {
  return webSha256Hex(typeof data === "string" ? new TextEncoder().encode(data) : data);
}

/**
 * GET a public file the way the spec asks for peer files: no cookies, a timeout and a
 * size cap. Returns { bytes, text, status, ok } or throws an Error with a plain message.
 */
export async function fetchPublic(url, { fetchImpl = globalThis.fetch, accept = "application/json" } = {}) {
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), TIMEOUT_MS) : null;
  let response;
  try {
    response = await fetchImpl(url, {
      credentials: "omit",
      redirect: "follow",
      referrerPolicy: "no-referrer",
      headers: { Accept: accept },
      signal: controller ? controller.signal : undefined,
    });
  } catch (error) {
    const why = error && error.name === "AbortError" ? `no answer within ${TIMEOUT_MS / 1000} s` : "network error or the site does not allow cross-origin reads (CORS)";
    throw new Error(`Could not fetch ${url}: ${why}.`);
  } finally {
    if (timer) clearTimeout(timer);
  }
  const declared = Number(response.headers?.get?.("content-length") || 0);
  if (declared > MAX_BYTES) throw new Error(`${url} is larger than ${MAX_BYTES / 1024} KB.`);
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.length > MAX_BYTES) throw new Error(`${url} is larger than ${MAX_BYTES / 1024} KB.`);
  return { status: response.status, ok: response.ok, bytes, text: new TextDecoder().decode(bytes) };
}

/**
 * Find a peer's card URL: an explicit URL, then the manifest's pq_trust.card pointer when
 * a site base is known (same origin only), then .well-known/pq-agent-card.json next to a
 * sub-path site's manifest, then /.well-known/pq-agent-card.json at the host root.
 */
export async function discoverCardUrls({ host, cardUrl, siteBase, fetchImpl = globalThis.fetch }) {
  const urls = [];
  if (cardUrl) urls.push(cardUrl);
  if (siteBase) {
    try {
      const manifestUrl = new URL("agent-manifest.json", siteBase).href;
      const { ok, text } = await fetchPublic(manifestUrl, { fetchImpl });
      const pointer = ok ? JSON.parse(text)?.pq_trust?.card : null;
      if (typeof pointer === "string") {
        const resolved = new URL(pointer, siteBase);
        if (resolved.origin === new URL(siteBase).origin) urls.push(resolved.href);
      }
    } catch {
      // Fall through to the well-known path.
    }
  }
  // A site served from a sub-path (for example user.github.io/project/) cannot publish at the
  // host root, so also look next to its agent-manifest.json.
  if (siteBase) {
    try {
      const sub = new URL(siteBase);
      if (sub.pathname !== "/") urls.push(new URL(CARD_PATH.replace(/^\/+/, ""), sub).href);
    } catch { /* a bad base is reported by the verifier */ }
  }
  if (host) urls.push(`${schemeFor(host)}//${host}/${CARD_PATH}`);
  return [...new Set(urls)];
}

/**
 * Verify a peer before the caller contacts its network. Delegates to packages/web.
 * Never throws: network trouble comes back as a refuse (or warn) verdict.
 */
export async function verifyPeer({
  host,
  cardUrl,
  networkName,
  siteBase,
  policy = DEFAULT_POLICY,
  pinnedKids = [],
  pinStore,
  now,
  checker,
  fetchImpl = globalThis.fetch,
  onStep = () => {},
} = {}) {
  const effective = { ...DEFAULT_POLICY, ...(policy || {}) };
  if (!host && siteBase) {
    try { host = new URL(siteBase).host; } catch { /* web reports the bad URL */ }
  }
  const candidates = siteBase ? await discoverCardUrls({ host, cardUrl, siteBase, fetchImpl }) : [cardUrl].filter(Boolean);
  if (!candidates.length) candidates.push(undefined); // web derives the well-known URL from host

  let verdict;
  for (const url of candidates) {
    verdict = await webVerifyPeer({
      host,
      cardUrl: url,
      networks: networkName ? [networkName] : undefined,
      kids: Array.isArray(pinnedKids) ? pinnedKids.filter(Boolean) : [],
      pinStore,
      policy: effective,
      checker,
      now,
      fetch: fetchImpl,
    });
    // Only a missing card moves on to the next candidate location.
    if (verdict.level !== "missing") break;
  }
  for (const check of verdict.checks || []) {
    try { onStep(check); } catch { /* trace errors never change the verdict */ }
  }
  return verdict;
}

/**
 * Ask the readiness checker about a URL. Returns { ok: true, report } or
 * { ok: false, error } with a plain sentence. Never invents a result.
 * With retryOnRateLimit, an HTTP 429 is tried once more after a short wait.
 */
export async function fetchReadiness(checkerUrl, targetUrl, { fetchImpl = globalThis.fetch, retryOnRateLimit = false, onWait = () => {}, sleep = (ms) => new Promise((r) => setTimeout(r, ms)) } = {}) {
  const first = await askChecker(checkerUrl, targetUrl, fetchImpl);
  // The checker allows a few fresh checks per address at a time. One patient retry is
  // enough for a visitor who clicked quickly; a second refusal is reported as it is.
  if (!retryOnRateLimit || first.ok || first.status !== 429) return first;
  try { onWait(RATE_LIMIT_WAIT_MS); } catch { /* a status line must never change the result */ }
  await sleep(RATE_LIMIT_WAIT_MS);
  return askChecker(checkerUrl, targetUrl, fetchImpl);
}

const RATE_LIMIT_WAIT_MS = 11000;

async function askChecker(checkerUrl, targetUrl, fetchImpl) {
  let url;
  try {
    url = new URL(checkerUrl);
    url.searchParams.set("url", targetUrl);
  } catch {
    return { ok: false, error: `The checker address "${checkerUrl}" is not a valid URL.` };
  }
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), 20000) : null;
  try {
    const response = await fetchImpl(url.href, {
      credentials: "omit",
      headers: { Accept: "application/json" },
      signal: controller ? controller.signal : undefined,
    });
    let body = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }
    if (!response.ok) {
      const code = body && body.error ? body.error : `HTTP ${response.status}`;
      const detail = body && body.detail ? ` (${body.detail})` : "";
      return { ok: false, error: `The checker refused or failed: ${code}${detail}.`, status: response.status, report: body };
    }
    if (!body || body.schema !== "pq-agent-trust/readiness/v1") {
      return { ok: false, error: "The checker answered, but not with a readiness/v1 report." };
    }
    return { ok: true, report: body };
  } catch (error) {
    const why = error && error.name === "AbortError" ? "it did not answer within 20 s" : "it is not reachable from this browser";
    return { ok: false, error: `The readiness checker at ${url.origin} could not be reached: ${why}. No transport result is shown.` };
  } finally {
    if (timer) clearTimeout(timer);
  }
}
