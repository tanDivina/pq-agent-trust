// Key pin stores for trust on first use (TOFU) with a rotation ratchet.
//
// A pin store maps a peer host to the kid(s) this caller trusts for it. verifyPeer uses it
// when the caller passes no explicit kids:
//   - no pin yet: a fully verified card is allowed and its kid is stored (first use);
//   - pin present: the card must carry that kid, or reach it through a signed key rotation
//     whose handover is still inside its notAfter window;
//   - rotation seen: the old pin is replaced by the new kid (ratchet), so a second successor
//     of the old key (a fork made with a leaked old key) is refused from then on.
// Without a store and without kids, nothing is remembered, so verifyPeer only gives "warn".

const STORAGE_KEY = 'pq-agent-trust/pins/v1';

/** In-memory pin store (per page, or per process in Node agents). */
export function createMemoryPinStore(initial = {}) {
  const map = new Map(Object.entries(initial).map(([h, k]) => [h, [...k]]));
  return {
    persistent: false,
    get(host) { return map.get(host) || null; },
    set(host, kids) { map.set(host, [...kids]); },
    delete(host) { map.delete(host); },
    entries() { return Object.fromEntries(map); },
  };
}

/**
 * Pin store backed by Web Storage (localStorage by default). Returns null when no
 * storage is available (private mode, workers, Node without a shim), so callers fall
 * back to "unpinned" rather than pretending to remember.
 */
export function createLocalPinStore(storage, key = STORAGE_KEY) {
  let s = storage;
  try {
    if (!s) s = globalThis.localStorage;
    if (!s) return null;
    const probe = `${key}/probe`;
    s.setItem(probe, '1');
    s.removeItem(probe);
  } catch {
    return null;
  }
  const read = () => {
    try {
      const v = JSON.parse(s.getItem(key) || '{}');
      return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
    } catch {
      return {};
    }
  };
  const write = (all) => {
    try { s.setItem(key, JSON.stringify(all)); } catch { /* quota or private mode: keep going */ }
  };
  return {
    persistent: true,
    get(host) {
      const v = read()[host];
      return Array.isArray(v) && v.length ? v.map(String) : null;
    },
    set(host, kids) {
      const all = read();
      all[host] = [...kids];
      write(all);
    },
    delete(host) {
      const all = read();
      delete all[host];
      write(all);
    },
    entries() { return read(); },
  };
}
