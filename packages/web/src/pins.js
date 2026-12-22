// Key pin stores for trust on first use (TOFU) with a rotation ratchet.
//
// A pin store maps a peer host to the kid(s) this caller trusts for it. verifyPeer uses it
// when the caller passes no explicit kids:
//   - no pin yet: a fully verified card is allowed and its kid is stored (first use);
//   - pin present: the card must carry that kid, or reach it through a signed key rotation
//     whose handover is still inside its notAfter window;
//   - rotation seen: the old pin is replaced by the new kid (ratchet), so a second successor
//     of the old key (a fork made with a leaked old key) is refused from then on.
//   - the newest issue date seen per host is kept too (getNewest/setNewest), so an older card
//     that is still inside its dates cannot be served again (rollback). verifyPeer uses this
//     part of the store even when the caller passes explicit kids.
// A store that cannot be read makes verifyPeer refuse; it is never treated as a first visit.
// Without a store and without kids, nothing is remembered, so verifyPeer only gives "warn".

const STORAGE_KEY = 'pq-agent-trust/pins/v1';

/** In-memory pin store (per page, or per process in Node agents). */
export function createMemoryPinStore(initial = {}) {
  const map = new Map(Object.entries(initial).map(([h, k]) => [h, [...k]]));
  const newest = new Map();
  return {
    persistent: false,
    get(host) { return map.get(host) || null; },
    set(host, kids) { map.set(host, [...kids]); },
    delete(host) { map.delete(host); },
    entries() { return Object.fromEntries(map); },
    getNewest(host) { return newest.get(host) || null; },
    setNewest(host, created) { newest.set(host, created); },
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
  // Damaged data throws. Reading it as "no pins yet" would let any key in as a first visit.
  const read = (k = key) => {
    const v = JSON.parse(s.getItem(k) || '{}');
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('saved pins are damaged');
    return v;
  };
  const write = (all, k = key) => {
    try { s.setItem(k, JSON.stringify(all)); } catch { /* quota or private mode: keep going */ }
  };
  return {
    persistent: true,
    get(host) {
      const all = read();
      if (!Object.hasOwn(all, host)) return null;
      const v = all[host];
      if (!Array.isArray(v) || !v.length) throw new Error(`the saved pin for ${host} is damaged`);
      return v.map(String);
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
    getNewest(host) {
      const all = read(`${key}/newest`);
      return Object.hasOwn(all, host) ? String(all[host]) : null;
    },
    setNewest(host, created) {
      const all = read(`${key}/newest`);
      all[host] = created;
      write(all, `${key}/newest`);
    },
  };
}
