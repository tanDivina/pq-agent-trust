// Peer verification for PQ Agent Cards (docs/ARCHITECTURE.md section 3).
// DOM-free: runs in browsers, workers and Node 22. fetch is injectable for tests.
//
// verifyPeer() never throws. It fails closed: anything other than a verified
// card whose bindings all match gives decision "refuse" (or "warn" where the
// policy explicitly allows it).

import { verifyCard } from '@pq-agent-trust/core';
import { sha256 } from '@noble/hashes/sha2.js';

export const CARD_PATH = '/.well-known/pq-agent-card.json';
export const CARD_MAX_BYTES = 64 * 1024;
export const FILE_MAX_BYTES = 1024 * 1024;
export const DEFAULT_TIMEOUT_MS = 5000;

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

/** True for https URLs, and for http on loopback (a browser secure context, used in local tests). */
export function isAllowedUrl(url) {
  try {
    const u = url instanceof URL ? url : new URL(url);
    if (u.protocol === 'https:') return true;
    return u.protocol === 'http:' && LOOPBACK.has(u.hostname);
  } catch {
    return false;
  }
}

/** Lowercase hex SHA-256 of bytes. */
export function sha256Hex(bytes) {
  const d = sha256(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
  let s = '';
  for (const b of d) s += b.toString(16).padStart(2, '0');
  return s;
}

function splitList(v) {
  if (v == null) return [];
  if (Array.isArray(v)) return v.map(String).map((s) => s.trim()).filter(Boolean);
  return String(v).split(/[\s,]+/).filter(Boolean);
}

/**
 * Normalize a policy. Accepts the manifest's snake_case pq_trust.policy and camelCase.
 * require: "pq-hybrid" (default) | "classical-ok"
 * onMissingCard: "refuse" (default) | "warn"
 * transport: "report" (default, attach checker result only) | "require-pq"
 * reverify: "session" (default) | "every-call"
 */
export function normalizePolicy(p = {}) {
  p = p || {};
  const require = p.require === 'classical-ok' ? 'classical-ok' : 'pq-hybrid';
  const missing = p.on_missing_card ?? p.onMissingCard;
  const transport = p.transport === 'require-pq' ? 'require-pq' : 'report';
  return {
    require,
    onMissingCard: missing === 'warn' ? 'warn' : 'refuse',
    transport,
    reverify: p.reverify === 'every-call' ? 'every-call' : 'session',
  };
}

/** Turn a checker attribute into the /check endpoint URL (accepts the service root or .../check). */
export function checkerEndpoint(checker) {
  if (!checker) return null;
  try {
    const u = new URL(checker);
    if (!isAllowedUrl(u)) return null;
    if (!/\/check\/?$/.test(u.pathname)) u.pathname = u.pathname.replace(/\/?$/, '/check');
    u.search = '';
    u.hash = '';
    return u.toString();
  } catch {
    return null;
  }
}

class FetchError extends Error {
  constructor(kind, message, status) {
    super(message);
    this.kind = kind; // "missing" | "unreachable" | "too-large" | "blocked"
    this.status = status;
  }
}

async function readCapped(res, max) {
  const len = Number(res.headers?.get?.('content-length'));
  if (Number.isFinite(len) && len > max) throw new FetchError('too-large', `response is ${len} bytes, limit ${max}`);
  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > max) {
        try { await reader.cancel(); } catch { /* ignore */ }
        throw new FetchError('too-large', `response exceeds ${max} bytes`);
      }
      chunks.push(value);
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) { out.set(c, off); off += c.byteLength; }
    return out;
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.byteLength > max) throw new FetchError('too-large', `response exceeds ${max} bytes`);
  return buf;
}

async function getBytes(fetchImpl, url, { max, timeoutMs, signal }) {
  if (!isAllowedUrl(url)) throw new FetchError('blocked', `refusing non-https URL ${url}`);
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(new Error('timeout')), timeoutMs);
  const onAbort = () => ctl.abort(signal.reason);
  if (signal) {
    if (signal.aborted) ctl.abort(signal.reason);
    else signal.addEventListener('abort', onAbort, { once: true });
  }
  try {
    let res;
    try {
      res = await fetchImpl(url, {
        method: 'GET',
        credentials: 'omit',
        // Default HTTP caching on purpose: the runtime's own later fetch of the
        // manifest and network can then be served the same bytes we hashed.
        redirect: 'follow',
        referrerPolicy: 'no-referrer',
        headers: { accept: 'application/json' },
        signal: ctl.signal,
      });
    } catch (e) {
      const timedOut = ctl.signal.aborted && !(signal && signal.aborted);
      throw new FetchError('unreachable', timedOut ? `timed out after ${timeoutMs} ms` : `network error (${e?.message || e})`);
    }
    if (res.status === 404 || res.status === 410) throw new FetchError('missing', `HTTP ${res.status}`, res.status);
    if (!res.ok) throw new FetchError('unreachable', `HTTP ${res.status}`, res.status);
    try {
      return await readCapped(res, max);
    } catch (e) {
      if (e instanceof FetchError) throw e;
      throw new FetchError('unreachable', `body read failed (${e?.message || e})`);
    }
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', onAbort);
  }
}

function parseJson(bytes) {
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
}

function hostOf(u) {
  try { return new URL(u).host; } catch { return null; }
}

function sameUrl(a, b) {
  try {
    const x = new URL(a); const y = new URL(b);
    x.hash = ''; y.hash = '';
    return x.toString() === y.toString();
  } catch {
    return false;
  }
}

function shortKid(kid) {
  return typeof kid === 'string' && kid.length > 12 ? `${kid.slice(0, 8)}...${kid.slice(-4)}` : kid || '';
}

const CORE_REASONS = {
  format: 'The agent card is malformed',
  alg: 'The agent card uses an unsupported signature algorithm',
  keys: 'The agent card public keys are malformed',
  kid: 'The key id does not match the published keys',
  created: 'The agent card has an invalid issue date',
  expires: 'The agent card has expired or has an invalid expiry',
  'ed25519-signature': 'The Ed25519 signature does not verify, so the card was changed after signing',
  'mldsa65-signature': 'The ML-DSA-65 signature does not verify',
  'key-rotation': 'The key rotation chain is broken',
  'trusted-kid': 'The card is signed by a key that is not pinned for this peer',
};

/**
 * Verify a peer agent.
 *
 * opts:
 *   host        peer host (host[:port]) as in the runtime consent info. Derived from origin or cardUrl if absent.
 *   origin      peer origin URL (alternative to host).
 *   cardUrl     explicit card URL. Default https://<host>/.well-known/pq-agent-card.json
 *   networks    network name(s) to check the hash binding for. Default: every network in the card.
 *   kids        pinned kid(s). Empty: trust on first use (reported, not failed).
 *   policy      see normalizePolicy().
 *   checker     readiness checker URL (service root or /check). Optional.
 *   now, fetch, timeoutMs, signal
 *
 * Returns PeerVerdict:
 *   { decision: "allow"|"refuse"|"warn",
 *     level: "pq-hybrid"|"classical-only"|"invalid"|"missing"|"unreachable",
 *     reason, checks: {name, ok, detail, network?}[], host, cardUrl, card?, kid?, expires?, name?,
 *     readiness?, pinned: boolean, checkedAt }
 */
export async function verifyPeer(opts = {}) {
  const fetchImpl = opts.fetch || globalThis.fetch?.bind(globalThis);
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const policy = normalizePolicy(opts.policy);
  const checks = [];
  const add = (name, ok, detail, extra) => {
    checks.push({ name, ok: !!ok, detail, ...(extra || {}) });
    return !!ok;
  };

  // Resolve host and card URL.
  let host = opts.host ? String(opts.host).toLowerCase() : null;
  if (!host && opts.origin) host = hostOf(opts.origin);
  let cardUrl = opts.cardUrl || null;
  if (!cardUrl && host) {
    const scheme = LOOPBACK.has(host.replace(/:\d+$/, '')) ? 'http' : 'https';
    cardUrl = `${scheme}://${host}${CARD_PATH}`;
  }
  if (cardUrl && !host) host = hostOf(cardUrl);
  const base = { host, cardUrl, checks, pinned: false, checkedAt: new Date().toISOString(), policy };

  const finish = (decision, level, reason, extra = {}) => ({ decision, level, reason, ...base, ...extra });

  if (!fetchImpl) {
    add('fetch', false, 'no fetch implementation available');
    return finish('refuse', 'unreachable', 'This environment cannot fetch agent cards.');
  }
  if (!cardUrl || !host || !isAllowedUrl(cardUrl)) {
    add('fetch', false, `no usable https card URL (${cardUrl || 'none'})`);
    return finish('refuse', 'invalid', 'The agent card address is not a valid https URL.');
  }

  // Transport check runs in parallel with the card work (it does not affect the
  // decision unless policy.transport is "require-pq").
  const endpoint = checkerEndpoint(opts.checker);
  const transportPromise = endpoint ? runChecker(fetchImpl, endpoint, host, opts.signal) : null;

  // 1. Fetch the card.
  let card;
  try {
    const bytes = await getBytes(fetchImpl, cardUrl, { max: CARD_MAX_BYTES, timeoutMs, signal: opts.signal });
    try {
      card = parseJson(bytes);
    } catch {
      add('fetch', false, `${cardUrl} is not valid UTF-8 JSON`);
      return finish('refuse', 'invalid', 'The agent card is not valid JSON.');
    }
    add('fetch', true, `${bytes.byteLength} bytes from ${cardUrl}`);
  } catch (e) {
    add('fetch', false, `${cardUrl}: ${e.message}`);
    if (e.kind === 'missing') {
      const warn = policy.onMissingCard === 'warn';
      return finish(warn ? 'warn' : 'refuse', 'missing',
        warn ? `No post-quantum agent card was found for ${host}; continuing because the policy allows it.`
          : `No post-quantum agent card was found for ${host}, and this site requires one.`);
    }
    if (e.kind === 'too-large') return finish('refuse', 'invalid', 'The agent card is larger than the 64 KB limit.');
    return finish('refuse', 'unreachable', `Could not fetch the agent card for ${host} (${e.message}).`);
  }

  const kids = splitList(opts.kids);
  base.pinned = kids.length > 0;
  base.card = card;

  // 2. Signatures (packages/core).
  const v = verifyCard(card, {
    now: opts.now,
    requireHybrid: policy.require === 'pq-hybrid',
    ...(kids.length ? { trustedKids: kids } : {}),
  });
  checks.push(...v.checks);
  base.kid = v.kid || undefined;
  // Name and expiry come from the card body, so only surface them once both signatures held
  // (a classical-only card that is otherwise valid also counts: the policy decides on it).
  const sigsOk = v.valid || (v.level === 'classical-only' && v.checks.every((c) => c.ok || c.name === 'hybrid-required'));
  if (sigsOk && card && typeof card === 'object') {
    base.name = typeof card.name === 'string' ? card.name : (typeof card.label === 'string' ? card.label : undefined);
    base.expires = card.proof && typeof card.proof.expires === 'string' ? card.proof.expires : undefined;
  }
  if (!kids.length && v.kid) add('pinning', true, `no pinned key for ${host}; trusting key ${shortKid(v.kid)} on first use`, { advisory: true });

  if (!v.valid) {
    const failed = v.checks.find((c) => !c.ok);
    if (v.level === 'classical-only' && failed?.name === 'hybrid-required') {
      return finish('refuse', 'classical-only',
        'The card has a classical-only signature (Ed25519), and this site requires post-quantum (ML-DSA-65).');
    }
    const why = CORE_REASONS[failed?.name] || 'The agent card does not verify';
    return finish('refuse', 'invalid', `${why}.`);
  }

  // 3. Origin binding: the card must name this host as its site.
  const siteBase = card.site && typeof card.site.base === 'string' ? card.site.base : null;
  const baseHost = siteBase && isAllowedUrl(siteBase) ? hostOf(siteBase) : null;
  if (!add('origin', baseHost === host,
    !siteBase ? 'card has no site.base, so it is not bound to any origin'
      : baseHost === host ? `card is bound to ${host}`
        : `card is bound to ${baseHost || siteBase}, not ${host} (copied card)`)) {
    return finish('refuse', 'invalid', siteBase
      ? `This card belongs to ${baseHost || 'another site'}, not ${host}.`
      : 'The card is not bound to any website origin.');
  }

  // 4. File bindings: manifest + network definitions, by SHA-256.
  const bind = await checkBindings({ card, host, siteBase, opts, fetchImpl, timeoutMs, add });
  if (!bind.ok) return finish('refuse', bind.level, bind.reason);

  // 5. Transport (optional).
  let readiness;
  if (transportPromise) {
    const t = await transportPromise;
    readiness = t.report;
    if (t.ok) {
      const tls = t.report.tls || {};
      const pq = tls.pqKeyExchange === true || t.report.pqKeyExchange?.supported === true;
      const group = tls.negotiatedGroup || t.report.pqKeyExchange?.group || 'unknown group';
      const detail = `${pq ? 'post-quantum' : 'classical'} key exchange (${group}), ${tls.version || t.report.tlsVersion || 'TLS ?'}`
        + `${Number.isFinite(t.report.score) ? `, score ${t.report.score}` : ''}${t.report.grade ? `, grade ${t.report.grade}` : ''}`;
      if (!add('transport', pq || policy.transport !== 'require-pq', detail, { pq, advisory: policy.transport !== 'require-pq' })) {
        return finish('refuse', v.level, `${host} does not offer post-quantum TLS key exchange, and this site requires it.`, { readiness });
      }
    } else {
      if (!add('transport', policy.transport !== 'require-pq', `checker: ${t.error}`, { advisory: policy.transport !== 'require-pq', pq: null })) {
        return finish('refuse', v.level, `Could not confirm post-quantum TLS for ${host} (${t.error}).`, { readiness });
      }
    }
  }

  if (v.level === 'classical-only') {
    return finish('warn', 'classical-only',
      'The card is signed with Ed25519 only. Allowed by policy, but it is not protected against quantum attacks.', { readiness });
  }
  return finish('allow', 'pq-hybrid',
    bind.files > 0
      ? 'Post-quantum hybrid signature verified, and the published agent files match the card.'
      : 'Post-quantum hybrid signature verified.', { readiness });
}

async function checkBindings({ card, host, siteBase, opts, fetchImpl, timeoutMs, add }) {
  const site = card.site || {};
  const cardNets = Array.isArray(card.networks) ? card.networks.filter((n) => n && typeof n === 'object') : [];
  const wanted = splitList(opts.networks ?? opts.network);
  const fetchOpts = { max: FILE_MAX_BYTES, timeoutMs, signal: opts.signal };

  for (const name of wanted) {
    if (!add('network-listed', cardNets.some((n) => n.name === name),
      cardNets.some((n) => n.name === name) ? `network ${name} is listed in the card` : `network ${name} is not listed in the signed card`, { network: name })) {
      return { ok: false, level: 'invalid', reason: `The signed card does not cover the network ${name}.` };
    }
  }
  const nets = wanted.length ? cardNets.filter((n) => wanted.includes(n.name)) : cardNets;

  if (!site.manifest && nets.length === 0) {
    add('manifest-sha256', true, 'card binds no agent files (identity card only)', { advisory: true });
    return { ok: true, files: 0 };
  }

  // The runtime always loads <site base>/agent-manifest.json, so that is what the card must bind.
  const expectedManifest = new URL('agent-manifest.json', siteBase).toString();
  if (!add('manifest-url', typeof site.manifest === 'string' && sameUrl(site.manifest, expectedManifest),
    typeof site.manifest === 'string' && sameUrl(site.manifest, expectedManifest) ? `manifest at ${expectedManifest}`
      : `card binds ${site.manifest || 'no manifest'}, but the runtime loads ${expectedManifest}`)) {
    return { ok: false, level: 'invalid', reason: 'The card does not bind the manifest the runtime will load.' };
  }

  let manifestBytes;
  try {
    manifestBytes = await getBytes(fetchImpl, expectedManifest, fetchOpts);
  } catch (e) {
    add('manifest-sha256', false, `could not fetch ${expectedManifest}: ${e.message}`);
    return { ok: false, level: e.kind === 'too-large' ? 'invalid' : 'unreachable', reason: `Could not fetch the agent manifest of ${host} to check it against the card.` };
  }
  const mHash = sha256Hex(manifestBytes);
  const mExpected = String(site.manifest_sha256 || '').toLowerCase();
  if (!add('manifest-sha256', mHash === mExpected,
    mHash === mExpected ? `sha256 ${mHash.slice(0, 16)}... matches the card`
      : `sha256 mismatch: served ${mHash.slice(0, 16)}..., card says ${mExpected.slice(0, 16) || '(none)'}...`)) {
    return { ok: false, level: 'invalid', reason: 'The agent manifest changed after the card was signed (sha256 mismatch).' };
  }

  let manifest;
  try {
    manifest = parseJson(manifestBytes);
  } catch {
    add('manifest-json', false, 'manifest is not valid JSON');
    return { ok: false, level: 'invalid', reason: 'The agent manifest is not valid JSON.' };
  }
  const liveNets = Array.isArray(manifest?.networks) ? manifest.networks : [];
  let files = 1;

  for (const net of nets) {
    const name = String(net.name || '');
    const hocon = typeof net.hocon === 'string' ? net.hocon : '';
    let hoconUrl;
    try { hoconUrl = new URL(hocon, siteBase).toString(); } catch { hoconUrl = null; }
    if (!add('network-url', !!hoconUrl && hostOf(hoconUrl) === host && isAllowedUrl(hoconUrl),
      hoconUrl ? `network ${name} file at ${hoconUrl}` : `network ${name} has no usable file URL`, { network: name })) {
      return { ok: false, level: 'invalid', reason: `The card points the network ${name} to a file outside ${host}.` };
    }
    const live = liveNets.find((n) => n && n.name === name);
    let liveUrl = null;
    try { liveUrl = live && typeof live.hocon === 'string' ? new URL(live.hocon, expectedManifest).toString() : null; } catch { /* ignore */ }
    if (!add('network-entry', !!liveUrl && sameUrl(liveUrl, hoconUrl),
      !live ? `manifest has no network named ${name}`
        : sameUrl(liveUrl, hoconUrl) ? `manifest entry ${name} points to the signed file`
          : `manifest entry ${name} points to ${liveUrl}, card signed ${hoconUrl}`, { network: name })) {
      return { ok: false, level: 'invalid', reason: `The manifest entry for ${name} does not point to the signed network file.` };
    }
    let bytes;
    try {
      bytes = await getBytes(fetchImpl, hoconUrl, fetchOpts);
    } catch (e) {
      add('network-sha256', false, `could not fetch ${hoconUrl}: ${e.message}`, { network: name });
      return { ok: false, level: e.kind === 'too-large' ? 'invalid' : 'unreachable', reason: `Could not fetch the network file ${name} to check it against the card.` };
    }
    const h = sha256Hex(bytes);
    const expected = String(net.sha256 || '').toLowerCase();
    if (!add('network-sha256', h === expected,
      h === expected ? `${name}: sha256 ${h.slice(0, 16)}... matches the card`
        : `${name}: sha256 mismatch, served ${h.slice(0, 16)}..., card says ${expected.slice(0, 16) || '(none)'}...`, { network: name })) {
      return { ok: false, level: 'invalid', reason: `The network file ${name} changed after signing (sha256 mismatch).` };
    }
    files += 1;
  }
  return { ok: true, files };
}

async function runChecker(fetchImpl, endpoint, host, signal) {
  const target = LOOPBACK.has(host.replace(/:\d+$/, '')) ? `http://${host}/` : `https://${host}/`;
  const url = `${endpoint}?url=${encodeURIComponent(target)}`;
  try {
    // The checker probes up to ~10 handshakes, so it gets a longer timeout than card fetches.
    const bytes = await getBytes(fetchImpl, url, { max: CARD_MAX_BYTES, timeoutMs: 20000, signal });
    const report = parseJson(bytes);
    if (!report || typeof report !== 'object' || report.error) {
      return { ok: false, error: report?.error ? String(report.error) : 'bad report', report };
    }
    return { ok: true, report };
  } catch (e) {
    return { ok: false, error: e.status ? `HTTP ${e.status}` : (e.message || 'unreachable') };
  }
}

/**
 * Small agent-facing API: trustPeer(cardUrl, policy) -> PeerVerdict.
 * policy may also carry kids, networks, checker, host (for cards hosted off the peer origin).
 */
export function trustPeer(cardUrl, policy = {}, extra = {}) {
  const p = policy || {};
  return verifyPeer({
    cardUrl,
    host: extra.host ?? p.host,
    kids: extra.kids ?? p.kids,
    networks: extra.networks ?? p.networks ?? p.network,
    checker: extra.checker ?? p.checker,
    now: extra.now ?? p.now,
    fetch: extra.fetch,
    timeoutMs: extra.timeoutMs,
    signal: extra.signal,
    policy: p,
  });
}

export { shortKid };
