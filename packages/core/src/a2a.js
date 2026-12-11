// A2A interop: express the same hybrid proof as two A2A AgentCardSignature entries
// (A2A specification section 8.4: JWS, RFC 7515, payload = RFC 8785 JCS of the card
// without "signatures"; protected header has alg, typ "JOSE" and kid).
//
//   signatures[0]: alg "EdDSA"     (RFC 8037, Ed25519)
//   signatures[1]: alg "ML-DSA-65" (draft-ietf-cose-dilithium JOSE name, pure ML-DSA, empty context)
//
// Both entries carry the same kid (our hybrid kid, SHA-256 over both public keys), and the
// public keys ride in the unprotected header as JWKs (OKP Ed25519 and AKP ML-DSA-65), so a
// verifier can recompute the kid and check that both signatures come from one key set.
// A verifier should treat the card as post-quantum signed only if BOTH entries verify.

import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { canonicalizeToBytes } from './canonicalize.js';
import { toBase64url, fromBase64url } from './base64url.js';
import { computeKid } from './card.js';

const ASCII = new TextEncoder();
const JSON_DEC = new TextDecoder('utf-8', { fatal: true });

function jwsInput(protectedB64, payloadBytes) {
  return ASCII.encode(`${protectedB64}.${toBase64url(payloadBytes)}`);
}

function payloadOf(card) {
  const { signatures: _s, ...rest } = card;
  return canonicalizeToBytes(rest);
}

/**
 * Sign an A2A AgentCard with an EdDSA and an ML-DSA-65 AgentCardSignature.
 * Existing signatures are replaced. The card must not contain default-valued
 * properties the A2A spec would strip before canonicalizing (false booleans, empty
 * optional lists): leave them out.
 * @param {object} card A2A AgentCard (JSON data)
 * @param {{ed25519: {publicKey, secretKey}, mldsa65: {publicKey, secretKey}}} keys
 */
export function signA2ACard(card, keys) {
  if (!card || typeof card !== 'object' || Array.isArray(card)) throw new TypeError('signA2ACard: card must be an object');
  const kid = computeKid(keys.ed25519.publicKey, keys.mldsa65.publicKey);
  const payload = payloadOf(card);
  const entry = (alg, jwk, sign) => {
    const prot = toBase64url(ASCII.encode(JSON.stringify({ alg, typ: 'JOSE', kid })));
    return { protected: prot, signature: toBase64url(sign(jwsInput(prot, payload))), header: { jwk } };
  };
  const { signatures: _old, ...rest } = card;
  return {
    ...rest,
    signatures: [
      entry('EdDSA', { kty: 'OKP', crv: 'Ed25519', x: toBase64url(keys.ed25519.publicKey) },
        (m) => ed25519.sign(m, keys.ed25519.secretKey)),
      entry('ML-DSA-65', { kty: 'AKP', alg: 'ML-DSA-65', pub: toBase64url(keys.mldsa65.publicKey) },
        (m) => ml_dsa65.sign(m, keys.mldsa65.secretKey)),
    ],
  };
}

/**
 * Verify the hybrid pair of A2A signatures made by signA2ACard. Never throws.
 * @param {object} card
 * @param {{trustedKids?: string[]}} [opts]
 * @returns {{valid: boolean, kid: string|null, detail: string}}
 */
export function verifyA2ACard(card, opts = {}) {
  try {
    if (!card || !Array.isArray(card.signatures)) return { valid: false, kid: null, detail: 'no signatures array' };
    const payload = payloadOf(card);
    const found = {};
    for (const s of card.signatures) {
      const header = JSON.parse(JSON_DEC.decode(fromBase64url(s.protected)));
      if (header.typ !== undefined && header.typ !== 'JOSE') continue;
      found[header.alg] = { s, header };
    }
    const ed = found.EdDSA;
    const pq = found['ML-DSA-65'];
    if (!ed || !pq) return { valid: false, kid: null, detail: 'needs both an EdDSA and an ML-DSA-65 signature' };
    const edPk = fromBase64url(ed.s.header?.jwk?.x || '');
    const pqPk = fromBase64url(pq.s.header?.jwk?.pub || '');
    if (edPk.length !== 32 || pqPk.length !== ml_dsa65.lengths.publicKey) return { valid: false, kid: null, detail: 'public key missing or wrong length' };
    const kid = computeKid(edPk, pqPk);
    if (ed.header.kid !== kid || pq.header.kid !== kid) return { valid: false, kid, detail: 'kid does not match the two public keys' };
    const okEd = ed25519.verify(fromBase64url(ed.s.signature), jwsInput(ed.s.protected, payload), edPk, { zip215: false });
    const okPq = ml_dsa65.verify(fromBase64url(pq.s.signature), jwsInput(pq.s.protected, payload), pqPk);
    if (!okEd || !okPq) return { valid: false, kid, detail: `${okEd ? '' : 'EdDSA '}${okPq ? '' : 'ML-DSA-65 '}signature invalid`.trim() };
    if (opts.trustedKids !== undefined && !(opts.trustedKids || []).includes(kid)) return { valid: false, kid, detail: `kid ${kid} not pinned` };
    return { valid: true, kid, detail: 'EdDSA and ML-DSA-65 signatures verified over the JCS card' };
  } catch (e) {
    return { valid: false, kid: null, detail: `malformed: ${e?.message || e}` };
  }
}
