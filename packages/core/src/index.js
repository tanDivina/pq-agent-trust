// @pq-agent-trust/core: public API (see SPEC.md "Core contract").
export { canonicalize, canonicalizeToBytes } from './canonicalize.js';
export { toBase64url, fromBase64url } from './base64url.js';
export {
  generateKeys,
  computeKid,
  publicKeysToJson,
  signCard,
  verifyCard,
  signingInput,
  createHandover,
  rotateCard,
  ALG_HYBRID,
  ALG_CLASSICAL,
  HANDOVER_TYPE,
  CARD_TYPE,
  DEFAULT_MAX_VALIDITY_MS,
  HANDOVER_DEFAULT_MS,
  HANDOVER_MAX_MS,
  ed25519Message,
} from './card.js';
export { signA2ACard, verifyA2ACard } from './a2a.js';
