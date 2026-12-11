// PQ Agent Card: hybrid Ed25519 + ML-DSA-65 (FIPS 204) signatures over the
// RFC 8785 canonical form of an agent card.
//
// Signed message (identical bytes for both algorithms):
//   UTF-8( JCS( card without "proof", plus "proof" holding every proof field
//               except sigEd25519 / sigMlDsa65 ) )
// so alg, kid, created, expires (and any extra proof field) are bound into
// both signatures and cannot be swapped or stripped.

import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { canonicalizeToBytes } from './canonicalize.js';
import { toBase64url, fromBase64url } from './base64url.js';

export const ALG_HYBRID = 'hybrid-ed25519-mldsa65';
export const ALG_CLASSICAL = 'ed25519';
export const HANDOVER_TYPE = 'pq-agent-trust/key-handover/v1';

const KID_PREFIX = new TextEncoder().encode('pq-agent-trust/kid/v1');
const ED25519_PK_LEN = 32;
const ED25519_SIG_LEN = 64;
const MLDSA65_PK_LEN = ml_dsa65.lengths.publicKey; // 1952
const MLDSA65_SIG_LEN = ml_dsa65.lengths.signature; // 3309
const DEFAULT_VALIDITY_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const DEFAULT_SKEW_MS = 5 * 60 * 1000; // 5 minutes
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const SIG_FIELDS = ['sigEd25519', 'sigMlDsa65'];

// ---------------------------------------------------------------- keys

/**
 * Generate a hybrid key set. Pass 32-byte seeds for deterministic test keys
 * only; production keys should use the default CSPRNG.
 * @param {{ed25519Seed?: Uint8Array, mldsa65Seed?: Uint8Array}} [opts]
 */
export function generateKeys(opts = {}) {
  const ed = ed25519.keygen(opts.ed25519Seed);
  const pq = ml_dsa65.keygen(opts.mldsa65Seed);
  return {
    ed25519: { publicKey: ed.publicKey, secretKey: ed.secretKey },
    mldsa65: { publicKey: pq.publicKey, secretKey: pq.secretKey },
  };
}

function concat(...arrs) {
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let o = 0;
  for (const a of arrs) {
    out.set(a, o);
    o += a.length;
  }
  return out;
}

/**
 * kid = base64url(SHA-256("pq-agent-trust/kid/v1" || 0x00 || ed25519Pk || mldsa65Pk)).
 * With no ML-DSA key (classical-only card) the mldsa65Pk part is empty.
 * Both public keys have fixed lengths, so the concatenation is unambiguous.
 * @param {Uint8Array} ed25519PublicKey
 * @param {Uint8Array} [mldsa65PublicKey]
 */
export function computeKid(ed25519PublicKey, mldsa65PublicKey) {
  const parts = [KID_PREFIX, new Uint8Array([0]), ed25519PublicKey];
  if (mldsa65PublicKey) parts.push(mldsa65PublicKey);
  return toBase64url(sha256(concat(...parts)));
}

/** Public half of a key set, as it appears in card.keys. */
export function publicKeysToJson(keys) {
  const out = {
    kid: computeKid(keys.ed25519.publicKey, keys.mldsa65 && keys.mldsa65.publicKey),
    ed25519: toBase64url(keys.ed25519.publicKey),
  };
  if (keys.mldsa65) out.mldsa65 = toBase64url(keys.mldsa65.publicKey);
  return out;
}

// ---------------------------------------------------------------- helpers

function toIso(t, name) {
  let d;
  if (t instanceof Date) d = t;
  else if (typeof t === 'number' || typeof t === 'string') d = new Date(t);
  else throw new TypeError(`${name}: expected Date, ISO string or epoch ms`);
  if (Number.isNaN(d.getTime())) throw new TypeError(`${name}: invalid date`);
  return d.toISOString();
}

function toMs(t) {
  if (t === undefined) return Date.now();
  if (t instanceof Date) return t.getTime();
  if (typeof t === 'number') return t;
  return Date.parse(t);
}

function parseIso(s) {
  if (typeof s !== 'string' || !ISO_RE.test(s)) return NaN;
  return Date.parse(s);
}

function withoutSigs(proof) {
  const p = {};
  for (const k of Object.keys(proof)) if (!SIG_FIELDS.includes(k)) p[k] = proof[k];
  return p;
}

/**
 * The exact bytes both signatures cover. Exported so other implementations can
 * test against it.
 * @param {object} signedOrDraftCard card with a proof (signature fields are ignored)
 */
export function signingInput(signedOrDraftCard) {
  const { proof, ...rest } = signedOrDraftCard;
  if (!proof || typeof proof !== 'object') throw new TypeError('signingInput: card has no proof');
  return canonicalizeToBytes({ ...rest, proof: withoutSigs(proof) });
}

function handoverInput(entry) {
  const { handover } = entry;
  return canonicalizeToBytes({
    type: HANDOVER_TYPE,
    from: entry.kid,
    fromEd25519: entry.ed25519,
    fromMlDsa65: entry.mldsa65,
    to: handover.to,
    at: handover.at,
  });
}

function deepClone(obj) {
  // Cards are JSON data; a JSON round trip also drops undefined members exactly
  // the way a verifier on the other side of the wire will see them.
  return JSON.parse(JSON.stringify(obj));
}

// ---------------------------------------------------------------- sign

/**
 * Sign an agent card with a hybrid Ed25519 + ML-DSA-65 proof.
 * Sets card.keys = {kid, ed25519, mldsa65, previousKeys?} from `keys`
 * (previousKeys already on the card are kept). Any existing proof is replaced.
 *
 * @param {object} card agent card (JSON data)
 * @param {ReturnType<typeof generateKeys>} keys
 * @param {{kid?: string, expiresAt?: Date|string|number, createdAt?: Date|string|number,
 *          classicalOnly?: boolean}} [opts]
 *   kid: optional assertion; must equal the derived kid.
 *   classicalOnly: TEST/DEMO ONLY, produce an Ed25519-only card (alg "ed25519").
 * @returns {object} signed card (new object)
 */
export function signCard(card, keys, opts = {}) {
  if (!card || typeof card !== 'object' || Array.isArray(card)) throw new TypeError('signCard: card must be an object');
  if (!keys || !keys.ed25519) throw new TypeError('signCard: keys.ed25519 required');
  const classical = !!opts.classicalOnly;
  if (!classical && !keys.mldsa65) throw new TypeError('signCard: keys.mldsa65 required for a hybrid card');

  // Validate as strict JSON data first (NaN, Infinity, Dates, bigint, lone
  // surrogates throw) so the clone below cannot silently change the content.
  canonicalizeToBytes(card);
  const { proof: _old, ...base } = deepClone(card);
  const pub = publicKeysToJson(classical ? { ed25519: keys.ed25519 } : keys);
  if (opts.kid !== undefined && opts.kid !== pub.kid) {
    throw new Error(`signCard: opts.kid ${opts.kid} does not match the kid derived from the keys (${pub.kid})`);
  }
  const prev = base.keys && Array.isArray(base.keys.previousKeys) ? base.keys.previousKeys : undefined;
  base.keys = prev && prev.length ? { ...pub, previousKeys: prev } : pub;

  const createdMs = opts.createdAt !== undefined ? toMs(opts.createdAt) : Date.now();
  const created = toIso(createdMs, 'createdAt');
  const expires = toIso(opts.expiresAt !== undefined ? opts.expiresAt : createdMs + DEFAULT_VALIDITY_MS, 'expiresAt');
  if (Date.parse(expires) <= Date.parse(created)) throw new RangeError('signCard: expiresAt must be after created');

  const proof = { alg: classical ? ALG_CLASSICAL : ALG_HYBRID, kid: pub.kid, created, expires };
  const draft = { ...base, proof };
  const msg = signingInput(draft);
  proof.sigEd25519 = toBase64url(ed25519.sign(msg, keys.ed25519.secretKey));
  if (!classical) proof.sigMlDsa65 = toBase64url(ml_dsa65.sign(msg, keys.mldsa65.secretKey));
  return draft;
}

/**
 * Build a signed handover entry: the OLD keys sign "my successor is newKid".
 * @param {ReturnType<typeof generateKeys>} oldKeys
 * @param {string} toKid kid of the new key set
 * @param {{at?: Date|string|number}} [opts]
 */
export function createHandover(oldKeys, toKid, opts = {}) {
  const entry = { ...publicKeysToJson(oldKeys) };
  if (!entry.mldsa65) throw new TypeError('createHandover: old keys must be hybrid');
  entry.handover = { to: toKid, at: toIso(opts.at !== undefined ? opts.at : Date.now(), 'at') };
  const msg = handoverInput(entry);
  entry.handover.sigEd25519 = toBase64url(ed25519.sign(msg, oldKeys.ed25519.secretKey));
  entry.handover.sigMlDsa65 = toBase64url(ml_dsa65.sign(msg, oldKeys.mldsa65.secretKey));
  return entry;
}

/**
 * Rotate keys: old keys sign a handover to the new kid, the entry is prepended
 * to card.keys.previousKeys (newest first), and the card is re-signed with the
 * new keys.
 * @param {object} card current (signed) card
 * @param {ReturnType<typeof generateKeys>} oldKeys
 * @param {ReturnType<typeof generateKeys>} newKeys
 * @param {{at?: Date|string|number, expiresAt?: Date|string|number, createdAt?: Date|string|number}} [opts]
 */
export function rotateCard(card, oldKeys, newKeys, opts = {}) {
  const newKid = computeKid(newKeys.ed25519.publicKey, newKeys.mldsa65.publicKey);
  const at = opts.at !== undefined ? opts.at : opts.createdAt !== undefined ? opts.createdAt : Date.now();
  const entry = createHandover(oldKeys, newKid, { at });
  const prev = card.keys && Array.isArray(card.keys.previousKeys) ? card.keys.previousKeys : [];
  const next = deepClone(card);
  next.keys = { previousKeys: [entry, ...prev] };
  return signCard(next, newKeys, { expiresAt: opts.expiresAt, createdAt: opts.createdAt });
}

// ---------------------------------------------------------------- verify

function decodeFixed(b64, len, label) {
  if (typeof b64 !== 'string') throw new Error(`${label} missing`);
  const bytes = fromBase64url(b64);
  if (bytes.length !== len) throw new Error(`${label} has ${bytes.length} bytes, expected ${len}`);
  return bytes;
}

function safeEdVerify(sig, msg, pk) {
  try {
    // zip215:false = strict RFC 8032 / FIPS 186-5 verification (no malleable encodings).
    return ed25519.verify(sig, msg, pk, { zip215: false });
  } catch {
    return false;
  }
}

function safePqVerify(sig, msg, pk) {
  try {
    return ml_dsa65.verify(sig, msg, pk);
  } catch {
    return false;
  }
}

/**
 * Verify a signed agent card.
 * @param {object} signedCard
 * @param {{now?: Date|string|number, requireHybrid?: boolean, trustedKids?: string[],
 *          clockSkewMs?: number}} [opts]
 *   requireHybrid (default true): a classical-only card yields valid=false.
 *   trustedKids: pinned kids; the card's kid must be one of them or reach one via
 *   a valid previousKeys handover chain.
 * @returns {{valid: boolean, level: 'pq-hybrid'|'classical-only'|'invalid',
 *            kid: string|null, checks: {name: string, ok: boolean, detail: string}[]}}
 */
export function verifyCard(signedCard, opts = {}) {
  const requireHybrid = opts.requireHybrid !== false;
  const skew = opts.clockSkewMs ?? DEFAULT_SKEW_MS;
  const nowMs = toMs(opts.now);
  const checks = [];
  const add = (name, ok, detail) => {
    checks.push({ name, ok: !!ok, detail });
    return !!ok;
  };
  const invalid = () => ({ valid: false, level: 'invalid', kid: kidOut, checks });
  let kidOut = null;

  // 1. structure
  const card = signedCard;
  if (!card || typeof card !== 'object' || Array.isArray(card)) {
    add('format', false, 'card is not a JSON object');
    return invalid();
  }
  const proof = card.proof;
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) {
    add('format', false, 'card has no proof object');
    return invalid();
  }
  const keys = card.keys;
  if (!keys || typeof keys !== 'object' || Array.isArray(keys)) {
    add('format', false, 'card has no keys object');
    return invalid();
  }
  let msg;
  try {
    msg = signingInput(card);
  } catch (e) {
    add('format', false, `cannot canonicalize card: ${e.message}`);
    return invalid();
  }
  add('format', true, `canonical signing input is ${msg.length} bytes (RFC 8785)`);

  // 2. algorithm
  const hybrid = proof.alg === ALG_HYBRID;
  if (!add('alg', hybrid || proof.alg === ALG_CLASSICAL,
    hybrid ? `${ALG_HYBRID} (Ed25519 + ML-DSA-65, FIPS 204)` :
    proof.alg === ALG_CLASSICAL ? 'ed25519 only (no post-quantum signature)' :
    `unsupported alg ${JSON.stringify(proof.alg)}`)) return invalid();

  // 3. keys + kid
  let edPk, pqPk;
  try {
    edPk = decodeFixed(keys.ed25519, ED25519_PK_LEN, 'keys.ed25519');
    if (hybrid) pqPk = decodeFixed(keys.mldsa65, MLDSA65_PK_LEN, 'keys.mldsa65');
    else if (keys.mldsa65 !== undefined) throw new Error('keys.mldsa65 present but proof alg is ed25519 (possible downgrade)');
    add('keys', true, hybrid ? 'Ed25519 (32 B) and ML-DSA-65 (1952 B) public keys' : 'Ed25519 (32 B) public key');
  } catch (e) {
    add('keys', false, e.message);
    return invalid();
  }
  const kid = computeKid(edPk, pqPk);
  kidOut = kid;
  const kidOk = proof.kid === kid && keys.kid === kid;
  if (!add('kid', kidOk, kidOk ? `kid ${kid} = SHA-256 of the public keys`
    : `kid mismatch: derived ${kid}, proof.kid ${proof.kid}, keys.kid ${keys.kid}`)) return invalid();

  // 4. validity window
  const createdMs = parseIso(proof.created);
  const expiresMs = parseIso(proof.expires);
  if (!add('created', Number.isFinite(createdMs) && createdMs <= nowMs + skew,
    !Number.isFinite(createdMs) ? 'proof.created is not an ISO 8601 UTC timestamp'
    : createdMs > nowMs + skew ? `created ${proof.created} is in the future` : `created ${proof.created}`)) return invalid();
  if (!add('expires', Number.isFinite(expiresMs) && expiresMs > createdMs && nowMs < expiresMs + skew,
    !Number.isFinite(expiresMs) ? 'proof.expires is not an ISO 8601 UTC timestamp'
    : expiresMs <= createdMs ? 'expires is not after created'
    : nowMs >= expiresMs + skew ? `expired at ${proof.expires}` : `valid until ${proof.expires}`)) return invalid();

  // 5. signatures (both over the same bytes)
  let edSig;
  try {
    edSig = decodeFixed(proof.sigEd25519, ED25519_SIG_LEN, 'proof.sigEd25519');
  } catch (e) {
    add('ed25519-signature', false, e.message);
    return invalid();
  }
  if (!add('ed25519-signature', safeEdVerify(edSig, msg, edPk),
    'Ed25519 signature over canonical card + proof metadata')) return invalid();

  if (hybrid) {
    let pqSig;
    try {
      pqSig = decodeFixed(proof.sigMlDsa65, MLDSA65_SIG_LEN, 'proof.sigMlDsa65');
    } catch (e) {
      add('mldsa65-signature', false,
        proof.sigMlDsa65 === undefined ? 'ML-DSA-65 signature missing although alg is hybrid (downgrade attempt)' : e.message);
      return invalid();
    }
    if (!add('mldsa65-signature', safePqVerify(pqSig, msg, pqPk),
      'ML-DSA-65 (FIPS 204) signature over the same bytes')) return invalid();
  } else if (proof.sigMlDsa65 !== undefined) {
    add('mldsa65-signature', false, 'ML-DSA-65 signature present but alg is ed25519');
    return invalid();
  }

  // 6. key rotation chain (newest first). Each entry's old keys sign a handover
  // to the next newer kid; entry[0] hands over to the current kid.
  const chainKids = [kid];
  const prev = keys.previousKeys;
  if (prev !== undefined) {
    let detail = '';
    let ok = Array.isArray(prev);
    if (!ok) detail = 'keys.previousKeys is not an array';
    let expectTo = kid;
    let laterAt = createdMs;
    for (let i = 0; ok && i < prev.length; i++) {
      const e = prev[i];
      try {
        if (!e || typeof e !== 'object' || !e.handover || typeof e.handover !== 'object') throw new Error('malformed entry');
        const oEd = decodeFixed(e.ed25519, ED25519_PK_LEN, 'ed25519');
        const oPq = decodeFixed(e.mldsa65, MLDSA65_PK_LEN, 'mldsa65');
        const oKid = computeKid(oEd, oPq);
        if (e.kid !== oKid) throw new Error('kid does not match its keys');
        if (e.handover.to !== expectTo) throw new Error(`hands over to ${e.handover.to}, expected ${expectTo}`);
        const atMs = parseIso(e.handover.at);
        if (!Number.isFinite(atMs) || atMs > laterAt + skew) throw new Error('handover time missing or out of order');
        if (chainKids.includes(oKid)) throw new Error('key reused in chain');
        const hmsg = handoverInput(e);
        const hEd = decodeFixed(e.handover.sigEd25519, ED25519_SIG_LEN, 'handover.sigEd25519');
        const hPq = decodeFixed(e.handover.sigMlDsa65, MLDSA65_SIG_LEN, 'handover.sigMlDsa65');
        if (!safeEdVerify(hEd, hmsg, oEd)) throw new Error('Ed25519 handover signature invalid');
        if (!safePqVerify(hPq, hmsg, oPq)) throw new Error('ML-DSA-65 handover signature invalid');
        chainKids.push(oKid);
        expectTo = oKid;
        laterAt = atMs;
      } catch (err) {
        ok = false;
        detail = `previousKeys[${i}]: ${err.message}`;
      }
    }
    if (!add('key-rotation', ok, ok ? `${prev.length} previous key(s), handover chain verified` : detail)) return invalid();
  }

  // 7. pinning
  if (opts.trustedKids !== undefined) {
    const trusted = Array.isArray(opts.trustedKids) ? opts.trustedKids : [];
    const hit = chainKids.find((k) => trusted.includes(k));
    if (!add('trusted-kid', hit !== undefined,
      hit === undefined ? `kid ${kid} not in trustedKids` :
      hit === kid ? 'kid is pinned' : `reaches pinned kid ${hit} through signed key rotation`)) return invalid();
  }

  // 8. policy
  const level = hybrid ? 'pq-hybrid' : 'classical-only';
  if (requireHybrid) {
    add('hybrid-required', hybrid, hybrid ? 'post-quantum signature present'
      : 'policy requires Ed25519 + ML-DSA-65; this card is classical-only');
  }
  const valid = checks.every((c) => c.ok);
  return { valid, level, kid, checks };
}
