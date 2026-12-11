// @pq-agent-trust/web: <pq-agent-badge>, verifyPeer/trustPeer for agents, guardConsent for the
// reference runtime. Importing this module registers <pq-agent-badge> when customElements exists.
export {
  verifyPeer,
  trustPeer,
  normalizePolicy,
  checkerEndpoint,
  sha256Hex,
  isAllowedUrl,
  shortKid,
  findDuplicateKey,
  CARD_PATH,
} from './verify.js';
export { guardConsent } from './consent.js';
export { createLocalPinStore, createMemoryPinStore } from './pins.js';
export { buildRows, stateFor, STATE_TEXT } from './rows.js';
export { PQAgentBadge, defineBadge } from './badge.js';
export { verifyCard, canonicalize } from '@pq-agent-trust/core';

import { defineBadge } from './badge.js';

defineBadge();
