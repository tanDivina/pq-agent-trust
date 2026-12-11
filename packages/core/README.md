# @pq-agent-trust/core

Hybrid post-quantum signatures for agent cards. Every card is signed twice over the same bytes: Ed25519 (classical, RFC 8032) and ML-DSA-65 (post-quantum, NIST FIPS 204). The card is canonicalized with JCS (RFC 8785) first, so any JSON serializer on any platform produces the same signed bytes.

Pure ESM JavaScript, no DOM, no Node built-ins. Runs in Node 22+ and in current browsers.

## Install

```sh
npm install @pq-agent-trust/core   # inside this repo: npm install at the root (workspaces)
```

Runtime dependencies (MIT licensed, pinned to exact versions):

| Package | Version | Used for |
| --- | --- | --- |
| `@noble/post-quantum` | 0.8.0 | ML-DSA-65 (FIPS 204) |
| `@noble/curves` | 2.5.0 | Ed25519 |
| `@noble/hashes` | 2.5.0 | SHA-256 (kid) |

## Quick start

```js
import { generateKeys, signCard, verifyCard } from '@pq-agent-trust/core';

const keys = generateKeys(); // keep keys.*.secretKey private, never commit it
const card = signCard(
  { agent_name: 'urn:agent:example:travel', label: 'Travel Planner', url: 'https://agents.example.org/travel' },
  keys,
  { expiresAt: '2027-01-10T00:00:00Z' }
);

const verdict = verifyCard(card);
// { valid: true, level: 'pq-hybrid', kid: '...', checks: [{ name, ok, detail }, ...] }
```

## API

### `generateKeys(opts?)`
Returns `{ ed25519: { publicKey, secretKey }, mldsa65: { publicKey, secretKey } }` as `Uint8Array`s (32/32 and 1952/4032 bytes). Uses the platform CSPRNG (`crypto.getRandomValues`). `opts.ed25519Seed` and `opts.mldsa65Seed` (32 bytes each) give deterministic keys for tests only.

### `signCard(card, keys, opts?)`
Returns a new object: the card plus `keys` and `proof`. The input is not mutated. The card must be plain JSON data (NaN, Infinity, Dates, bigint and lone surrogates throw).

- `opts.expiresAt` (Date, ISO string or epoch ms). Default: 30 days after `created`.
- `opts.createdAt` defaults to now.
- `opts.kid` optional assertion; throws if it does not equal the kid derived from the keys.
- `opts.classicalOnly` test and demo only: produce an Ed25519-only card (`alg: "ed25519"`), so you can show a verifier refusing it.

Output shape:

```json
{
  "agent_name": "...",
  "keys": { "kid": "<b64url>", "ed25519": "<b64url 32 B>", "mldsa65": "<b64url 1952 B>", "previousKeys": [] },
  "proof": {
    "alg": "hybrid-ed25519-mldsa65",
    "kid": "<b64url>",
    "created": "2026-12-10T12:00:00.000Z",
    "expires": "2027-01-09T12:00:00.000Z",
    "sigEd25519": "<b64url 64 B>",
    "sigMlDsa65": "<b64url 3309 B>"
  }
}
```

All binary values are unpadded base64url (RFC 4648 section 5), decoded strictly. `previousKeys` only appears after a rotation.

### `verifyCard(signedCard, opts?)`
Never throws. Returns `{ valid, level, kid, checks }`.

- `opts.now` (Date, ISO string or epoch ms). Default: now.
- `opts.requireHybrid` default `true`. A classical-only card then gets `level: "classical-only"`, `valid: false`.
- `opts.trustedKids` pinned kids. The card passes if its kid is pinned, or if a pinned kid hands over to it through a valid `previousKeys` chain.
- `opts.clockSkewMs` default 5 minutes, applied to `created` and `expires`.

Checks, in order (verification stops at the first failure):

| name | meaning |
| --- | --- |
| `format` | card is an object with `keys` and `proof` and canonicalizes per RFC 8785 |
| `alg` | `hybrid-ed25519-mldsa65` or `ed25519` |
| `keys` | public keys decode to the right lengths; an `ed25519` card must not carry an ML-DSA key |
| `kid` | `proof.kid` and `keys.kid` equal the kid derived from the public keys |
| `created` | ISO 8601 UTC, not in the future |
| `expires` | ISO 8601 UTC, after `created`, not passed |
| `ed25519-signature` | strict RFC 8032 verification (`zip215: false`) |
| `mldsa65-signature` | ML-DSA-65 verification; a missing signature on a hybrid card is reported as a downgrade attempt |
| `key-rotation` | only when `keys.previousKeys` exists: every handover is signed by both old keys |
| `trusted-kid` | only when `trustedKids` is given |
| `hybrid-required` | only when `requireHybrid` is true |

`level`:
- `pq-hybrid`: both signatures verified.
- `classical-only`: a correctly signed `alg: "ed25519"` card. Valid only with `requireHybrid: false`.
- `invalid`: any other failure (tampering, expiry, wrong keys, stripped signature, broken rotation chain, unpinned kid).

### `rotateCard(card, oldKeys, newKeys, opts?)`
The old keys sign a handover statement to the new kid with both algorithms; the entry is prepended to `keys.previousKeys` (newest first) and the card is re-signed with the new keys. Accepts `at`, `createdAt`, `expiresAt`.

Handover statement (JCS, signed by the old Ed25519 and ML-DSA-65 keys):
```json
{ "type": "pq-agent-trust/key-handover/v1", "from": "<old kid>", "fromEd25519": "...", "fromMlDsa65": "...", "to": "<new kid>", "at": "<ISO time>" }
```
Rotation proves continuity, it does not revoke. If an old key leaks, its holder can sign a handover too, so pin current kids where you can and keep card lifetimes short.

### `canonicalize(value)` / `canonicalizeToBytes(value)`
RFC 8785 JCS. Keys sorted by UTF-16 code units, ECMAScript number formatting, ECMAScript string escaping, errors on NaN, Infinity and lone surrogates. Object members set to `undefined` are dropped (as in a JSON round trip).

### Other exports
`computeKid(ed25519Pk, mldsa65Pk?)`, `publicKeysToJson(keys)`, `signingInput(card)`, `createHandover(oldKeys, toKid, opts?)`, `toBase64url`, `fromBase64url`, `ALG_HYBRID`, `ALG_CLASSICAL`, `HANDOVER_TYPE`.

## What exactly is signed

```
message = UTF-8( JCS( card without "proof", plus "proof" with every field except sigEd25519 and sigMlDsa65 ) )
sigEd25519 = Ed25519.sign(message)
sigMlDsa65 = ML-DSA-65.sign(message)        // FIPS 204 pure mode, empty context, hedged
kid = base64url( SHA-256( "pq-agent-trust/kid/v1" || 0x00 || ed25519Pk || mldsa65Pk ) )
```

Because `alg`, `kid`, `created` and `expires` are inside the message, an attacker cannot extend the expiry, swap keys, or relabel a hybrid card as classical without breaking both signatures. Stripping `sigMlDsa65` from a hybrid card yields `invalid`, never `pq-hybrid` and never `classical-only`.

The hybrid is an AND: a forger has to break both Ed25519 and ML-DSA-65. Today that protects against a classical attacker who finds a flaw in the young ML-DSA code, and later against a quantum attacker who can break Ed25519.

## Browser use and bundle size

The package has no Node-specific imports. Measured with esbuild 0.28.2 (`--bundle --minify --format=esm --platform=browser`):

| | minified | gzip -9 |
| --- | --- | --- |
| full core (sign + verify + keygen) | 70.6 KB | 25.8 KB |

Breakdown of the minified bundle: `@noble/curves` 24.7 KB, `@noble/post-quantum` (ML-DSA only) 19.3 KB, `@noble/hashes` 17.0 KB, this package 10.6 KB. Import from `@pq-agent-trust/core` and let your bundler tree-shake; the core only pulls the `ml-dsa.js` entry of `@noble/post-quantum`, not ML-KEM, SLH-DSA or Falcon.

Checked in headless Chrome 158: keygen, sign, verify and stripped-signature rejection all ran from the ESM bundle.

## Tests

```sh
npm test          # node --test "test/*.test.js"
```

- `canonicalize.test.js`: RFC 8785 vectors from the RFC text (sections 3.2.2, 3.2.3, 3.2.4 and all of Appendix B), plus error cases.
- `base64url.test.js`: RFC 4648 section 10 vectors, strict-decoding cases.
- `mldsa-kat.test.js`: known-answer tests for ML-DSA-65 from NIST ACVP-Server FIPS 204 vectors (keyGen from seed, deterministic sigGen with context). The full ACVP ML-DSA-65 sets (25 keyGen, 15 deterministic external/pure sigGen) were all checked once during development; a subset is vendored in `test/vectors/`.
- `card.test.js`: round trip, wire round trip with key reordering, tampering of every kind of field, proof metadata, signature bit flips, swapped and grafted keys, downgrade by stripping the ML-DSA signature, classical-only policy, expiry and clock skew, pinning, two-step key rotation, forged handovers, garbage input.

## Security notes

- Audit status (from each package's README, checked Dec 10 2026): `@noble/curves` was audited at 2.3.0 by Trail of Bits (Aug 2026); `@noble/hashes` has been independently audited (sha2 in scope); `@noble/post-quantum` has NOT been independently audited yet. It was self-audited at 0.6.1 (Apr 2026), and an independent ACVP reproducibility study covered 0.7.0. This is a further reason the scheme is hybrid: a flaw in the ML-DSA code alone cannot forge a card. The ACVP KATs in this repo confirm FIPS 204 output for the vectors tested, not side-channel resistance.
- JavaScript cannot guarantee constant-time execution. Signing happens wherever the agent's secret key lives; verification only handles public data.
- Secret keys are raw `Uint8Array`s. Storing them (env var, KMS, WebCrypto-wrapped) is the caller's job. Never commit them.

## License

Apache-2.0.
