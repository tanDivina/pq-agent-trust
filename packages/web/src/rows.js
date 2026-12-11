// Turn a PeerVerdict into the fixed list of rows the badge shows. DOM-free so it is
// tested in Node. Every check is always listed, also the ones that were not reached
// or not configured, so a reader sees what was and was not verified.

const LABELS = {
  fetch: 'Card published',
  format: 'Card format (RFC 8785)',
  alg: 'Signature algorithm',
  keys: 'Public keys',
  kid: 'Key id',
  type: 'Document type',
  created: 'Issued',
  expires: 'Expiry',
  'ed25519-signature': 'Ed25519 signature',
  'mldsa65-signature': 'ML-DSA-65 signature (FIPS 204)',
  'key-rotation': 'Key rotation',
  pinning: 'Key pinning',
  'hybrid-required': 'Hybrid signature required',
  origin: 'Bound to this origin',
  manifest: 'Agent manifest hash',
  transport: 'Post-quantum TLS',
};

const CORE_ORDER = ['fetch', 'format', 'type', 'alg', 'keys', 'kid', 'created', 'expires',
  'ed25519-signature', 'mldsa65-signature', 'key-rotation', 'pinning', 'hybrid-required'];

/**
 * @returns {{ key, label, status: "pass"|"fail"|"note"|"skip", statusText, detail }[]}
 */
export function buildRows(verdict, { checker = false } = {}) {
  const checks = Array.isArray(verdict?.checks) ? verdict.checks : [];
  const byName = (n) => checks.filter((c) => c.name === n);
  const firstFail = checks.findIndex((c) => !c.ok && !c.advisory);
  const stopped = firstFail !== -1;
  const policy = verdict?.policy || {};
  const rows = [];

  const fromCheck = (key, c, label = LABELS[key]) => {
    const status = c.ok ? (c.advisory && c.pq !== true && key !== 'manifest' ? 'note' : 'pass') : (c.advisory ? 'note' : 'fail');
    rows.push({ key, label, status, statusText: STATUS_TEXT[status], detail: c.detail || '' });
  };
  const absent = (key, detail, label = LABELS[key]) => {
    rows.push({ key, label, status: 'skip', statusText: stopped ? 'Not reached' : 'Not checked', detail });
  };

  for (const key of CORE_ORDER) {
    let found = key === 'pinning' ? [...byName('trusted-kid'), ...byName('pinning')] : byName(key);
    if (found.length) {
      fromCheck(key, found.find((c) => !c.ok) || found[found.length - 1]);
      continue;
    }
    const sigsDone = byName('ed25519-signature').some((c) => c.ok);
    if (key === 'mldsa65-signature' && sigsDone) {
      const warn = verdict?.decision === 'warn';
      rows.push({ key, label: LABELS[key], status: warn ? 'note' : 'fail', statusText: warn ? 'Missing' : 'Fail',
        detail: 'card carries no post-quantum signature (classical-only)' });
    } else if (key === 'key-rotation' && sigsDone && !stopped) {
      rows.push({ key, label: LABELS[key], status: 'skip', statusText: 'None', detail: 'no previous keys recorded' });
    } else if (key === 'key-rotation' && sigsDone) {
      absent(key, 'no previous keys recorded');
    } else if (key === 'hybrid-required' && policy.require === 'classical-ok') {
      rows.push({ key, label: LABELS[key], status: 'skip', statusText: 'Off', detail: 'policy accepts classical-only cards' });
    } else {
      absent(key, stopped ? 'an earlier check failed' : '');
    }
  }

  // Origin binding.
  const origin = byName('origin');
  if (origin.length) fromCheck('origin', origin[0]);
  else absent('origin', stopped ? 'an earlier check failed' : '');

  // Manifest binding (several sub-checks collapse into one row).
  const man = [...byName('manifest-url'), ...byName('manifest-sha256'), ...byName('manifest-json')];
  if (man.length) {
    const c = man.find((x) => !x.ok) || man.find((x) => x.name === 'manifest-sha256') || man[man.length - 1];
    if (c.advisory && c.ok) rows.push({ key: 'manifest', label: LABELS.manifest, status: 'note', statusText: 'None', detail: c.detail });
    else fromCheck('manifest', c);
  } else {
    absent('manifest', stopped ? 'an earlier check failed' : '');
  }

  // One row per network.
  const netChecks = checks.filter((c) => c.network);
  const names = [...new Set(netChecks.map((c) => c.network))];
  for (const name of names) {
    const mine = netChecks.filter((c) => c.network === name);
    const c = mine.find((x) => !x.ok) || mine.find((x) => x.name === 'network-sha256') || mine[mine.length - 1];
    const done = mine.some((x) => x.name === 'network-sha256') || !c.ok;
    if (done) fromCheck(`network:${name}`, c, `Network ${name} hash`);
    else absent(`network:${name}`, 'an earlier check failed', `Network ${name} hash`);
  }

  // Transport.
  const t = byName('transport');
  if (t.length) fromCheck('transport', t[0]);
  else absent('transport', checker ? (stopped ? 'an earlier check failed' : '') : 'no readiness checker configured');

  return rows;
}

export const STATUS_TEXT = { pass: 'Pass', fail: 'Fail', note: 'Note', skip: 'Not checked' };

/** Display text per state, used by the badge and handy for host UIs. */
export const STATE_TEXT = {
  loading: { title: 'Checking agent', short: 'Checking' },
  verified: { title: 'Post-quantum verified', short: 'PQ verified' },
  classical: { title: 'Classical signature only', short: 'Classical only' },
  unpinned: { title: 'PQ signature valid, key not pinned', short: 'Not pinned' },
  refused: { title: 'Not trusted', short: 'Not trusted' },
  missing: { title: 'No PQ agent card', short: 'No card' },
  error: { title: 'Unreachable', short: 'Unreachable' },
};

/** Map a verdict to the badge state attribute (ARCHITECTURE.md 4.1). */
export function stateFor(verdict) {
  if (!verdict) return 'loading';
  if (verdict.decision === 'allow' && verdict.level === 'pq-hybrid') return 'verified';
  // Valid hybrid card, but no pinned key: identity rests on TLS alone (README "Honest limits").
  if (verdict.decision === 'warn' && verdict.level === 'pq-hybrid') return 'unpinned';
  if (verdict.level === 'classical-only') return verdict.decision === 'warn' ? 'classical' : 'refused';
  if (verdict.level === 'missing') return 'missing';
  if (verdict.level === 'unreachable') return 'error';
  return 'refused';
}
