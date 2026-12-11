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
} from './card.js';
