// Test fixtures: fictional peer sites signed at runtime with fresh keys (test-only, never stored).
import { generateKeys, signCard } from '@pq-agent-trust/core';
import { sha256Hex } from '../src/verify.js';

const enc = new TextEncoder();

/** Build a signed peer site. Returns { files: Map<url, bytes>, card, keys, base }. */
export function makeSite({ host = 'courier.example', scheme = 'https', network = 'isla_courier', keys = generateKeys(),
  classicalOnly = false, expiresAt, createdAt, cardOverrides = {} } = {}) {
  const base = `${scheme}://${host}/`;
  const hoconUrl = `${base}${network}.network.json`;
  const manifest = {
    name: 'Isla Courier (fictional)',
    networks: [{ name: network, front_man: 'courier_desk', hocon: `./${network}.network.json` }],
  };
  const networkDef = {
    name: network,
    front_man: 'courier_desk',
    agents: [{ name: 'courier_desk', instructions: 'Quote demo deliveries in Cayo Lumen.', tools: [] }],
  };
  const manifestBytes = enc.encode(JSON.stringify(manifest, null, 2));
  const networkBytes = enc.encode(JSON.stringify(networkDef, null, 2));
  const body = {
    type: 'pq-agent-card/v1',
    spec_profile: 'worldwide-agentic-web-mvp-0.3',
    id: `urn:pqat:${host}:${network}`,
    name: 'Isla Courier',
    site: { base, manifest: `${base}agent-manifest.json`, manifest_sha256: sha256Hex(manifestBytes) },
    networks: [{ name: network, front_man: 'courier_desk', url: `${base}${network}`, hocon: hoconUrl, sha256: sha256Hex(networkBytes) }],
    ...cardOverrides,
  };
  const card = signCard(body, keys, { classicalOnly, expiresAt, createdAt });
  const files = new Map([
    [`${base}.well-known/pq-agent-card.json`, enc.encode(JSON.stringify(card))],
    [`${base}agent-manifest.json`, manifestBytes],
    [hoconUrl, networkBytes],
  ]);
  return { files, card, keys, base, host, network, hoconUrl };
}

/** fetch() stand-in over a Map of url -> bytes | Response | (() => Response) | Error. Records calls. */
export function mockFetch(...maps) {
  const all = new Map();
  for (const m of maps) for (const [k, v] of m) all.set(k, v);
  const calls = [];
  const fn = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    if (init.signal?.aborted) throw new DOMException('aborted', 'AbortError');
    const v = all.get(String(url));
    if (v === undefined) return new Response('not found', { status: 404 });
    if (v instanceof Error) throw v;
    if (typeof v === 'function') return v(init);
    if (v instanceof Response) return v;
    return new Response(v, { status: 200, headers: { 'content-type': 'application/json' } });
  };
  fn.calls = calls;
  fn.files = all;
  return fn;
}

export const json = (obj) => enc.encode(JSON.stringify(obj));
