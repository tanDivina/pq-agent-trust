# @pq-agent-trust/web

A drop-in `<pq-agent-badge>` web component and a small JS API that let a website, or an agent running in the browser, decide whether to trust another agent. It fetches the peer's PQ Agent Card, verifies the hybrid Ed25519 + ML-DSA-65 signature in the browser with `@pq-agent-trust/core`, checks that the card is bound to the peer's origin and to the exact agent files it serves (SHA-256), and can attach a post-quantum TLS readiness report from the checker service.

Vanilla custom element, shadow DOM, no framework. Custom SVG marks, light and dark themes, keyboard and screen reader friendly.

## Embed

ESM (recommended):

```html
<script type="module" src="/vendor/pq-agent-trust.min.js"></script>
<pq-agent-badge src="https://courier.example/.well-known/pq-agent-card.json"></pq-agent-badge>
```

Single classic script (CDN style, no `type="module"` needed; also exposes `window.PQAgentTrust`):

```html
<script src="/vendor/pq-agent-badge.min.js"></script>
<pq-agent-badge origin="https://courier.example" network="isla_courier"
                checker="https://checker.example/check" compact></pq-agent-badge>
```

Copy the file from `dist/` to your site. Once the repo is public it can also be served from a CDN that mirrors GitHub or npm; no public URL exists yet.

If your site sends a Content-Security-Policy, add the peer origins and the checker origin to `connect-src`.

## Attributes

| Attribute | Meaning |
| --- | --- |
| `src` or `card` | Card URL. The peer host is taken from it unless `origin` is set. |
| `origin` | Peer origin. Without `src`, the card is fetched from `<origin>/.well-known/pq-agent-card.json`. With `src`, the card must still be bound to this origin (lets a card live on another host). |
| `network` | Network name(s) whose file hash must match the card. Default: every network the card lists. |
| `require` | `pq-hybrid` (default): refuse classical-only cards. `classical-ok`: show them as a warning. |
| `kids` | Space separated pinned key ids. Without `kids` or `tofu`, a valid card shows as "PQ signature valid, key not pinned" (state `unpinned`), never as verified. |
| `tofu` | Trust on first use: pin the first verified key per host in `localStorage` and refuse a different key later; on a signed key rotation the pin moves to the new key (ratchet). Falls back to a per-page memory store when storage is blocked. |
| `checker` | Readiness checker URL (service root or `/check`). Adds the PQ TLS row. |
| `transport` | `require-pq` refuses peers whose TLS does not negotiate a post-quantum group. Default `report`. |
| `on-missing` | `warn` to accept peers without a card (default refuse). |
| `compact` | One-line pill. Click or press Enter to expand. |
| `open` | Panel expanded. Reflected when the visitor toggles it. |
| `theme` | `light` or `dark` to override `prefers-color-scheme`. |
| `label` | Prefix of the accessible name (default "Agent trust"). |

Reflected by the element: `state`, `level`, `decision`.

| `state` | Shown as | When |
| --- | --- | --- |
| `loading` | Checking agent | Fetch and verification running |
| `verified` | Post-quantum verified | Both signatures valid, key pinned (`kids`) or pinned on first use (`tofu`), origin and file hashes match, policy met |
| `unpinned` | PQ signature valid, key not pinned | Everything verifies, but no key is pinned, so the identity rests on TLS alone (decision `warn`) |
| `classical` | Classical signature only | Valid Ed25519-only card and the policy is `classical-ok` |
| `refused` | Not trusted / Refused: classical signature only | Tampered, expired, copied, unpinned, hash mismatch, or policy failure |
| `missing` | No PQ agent card | The card URL returned 404 or 410 |
| `error` | Unreachable | Network error, timeout or HTTP error |

Each state has its own mark shape and outline style, and its own text, so color is never the only signal.

The expanded panel lists every check, including the ones that were not reached or not configured: card published, RFC 8785 format, algorithm, public keys, key id, issued, expiry, Ed25519 signature, ML-DSA-65 signature, key rotation, key pinning, hybrid required, origin binding, manifest hash, one row per network hash, and post-quantum TLS. "View card JSON" shows the raw card.

Theming: `--pq-ok`, `--pq-warn`, `--pq-bad`, `--pq-muted`, `--pq-fg`, `--pq-bg`, `--pq-border`, `--pq-radius`, `--pq-font`, `--pq-mono`, plus `::part(badge|summary|mark|title|subtitle|panel)`.

Events (bubble and cross the shadow boundary): `pq-verdict` with `detail` = PeerVerdict after every check; `pq-error` when the card could not be fetched. Methods: `el.verify()` re-runs and resolves with the verdict, `el.verdict`, `el.card`.

Accessibility: native button with `aria-expanded` and `aria-controls`, a polite `role="status"` live region that announces the result sentence, Escape closes the panel and returns focus, visible focus rings, `prefers-reduced-motion` and forced-colors support.

## JS API for agents

```js
import { trustPeer, verifyPeer, guardConsent } from '@pq-agent-trust/web';

const verdict = await trustPeer('https://courier.example/.well-known/pq-agent-card.json', { require: 'pq-hybrid' });
if (verdict.decision !== 'allow') console.log(verdict.reason);
```

`trustPeer(cardUrl, policy?, extra?)` is a short form of `verifyPeer`. The policy object may also carry `kids`, `networks`, `checker` and `host`.

`verifyPeer({ host | origin | cardUrl, networks?, kids?, pinStore?, policy?, checker?, now?, fetch?, timeoutMs?, signal? })` never throws and returns:

```ts
{
  decision: 'allow' | 'refuse' | 'warn',
  level: 'pq-hybrid' | 'classical-only' | 'invalid' | 'missing' | 'unreachable',
  reason: string,                     // one plain sentence for UI and traces
  checks: { name, ok, detail, network?, advisory? }[],
  host, cardUrl, card?, kid?, name?, expires?, pinned, readiness?, checkedAt, policy,
  pinSource: 'caller' | 'store' | 'first-use' | 'none',
  binding?: { siteBase, networks: string[] | null }   // what an allow covers (guardConsent enforces it)
}
```

Pinning decides how much a valid card proves:

- `kids` given: the card's kid must be one of them, or reach one through a signed rotation still inside its handover window. Otherwise `refuse`.
- `pinStore` given (`createLocalPinStore()` for `localStorage`, `createMemoryPinStore()` for a process): first use pins the kid after every check passes (`allow`), later uses must match it, and a valid rotation moves the pin to the new kid (ratchet), so a second successor of the old key is refused.
- Neither: a fully valid card gives `warn` (level `pq-hybrid`), not `allow`. Without a pin, anyone who can serve files on the host (or impersonate it with a forged TLS certificate) can sign a fresh card with new keys, so the signature proves no more than TLS does.

Cards are parsed strictly: duplicate member names are refused (I-JSON, RFC 7493), the `type` must be `pq-agent-card/v1` (an offer or order signed with the same keys is not accepted as a card), and redirects are only followed to https URLs on the same host.

Policy (snake_case from `agent-manifest.json` `pq_trust.policy`, or camelCase): `require` (`pq-hybrid` | `classical-ok`), `on_missing_card` (`refuse` | `warn`), `transport` (`report` | `require-pq`), `reverify` (`session` | `every-call`). Unknown values fall back to the strict option.

Steps, failing closed at the first hard failure (docs/ARCHITECTURE.md section 3):

1. Fetch the card: https only (http allowed only on loopback for local tests), no cookies, no referrer, 5 s timeout, 64 KB cap.
2. `verifyCard` from `@pq-agent-trust/core`, with `requireHybrid` from the policy and pinned kids.
3. Origin binding: `card.site.base` must be on the peer host. A valid card copied to another host is refused.
4. File binding: `card.site.manifest` must be `<site.base>agent-manifest.json` (what the runtime loads); the served manifest and every bound network file must match the card's SHA-256; the live manifest entry must point to the signed network file.
5. Optional transport check through the checker (`GET /check?url=`), run in parallel.

Name and expiry are only surfaced after the signatures verify, so a forged card cannot put its own name in the badge.

### guardConsent for the reference runtime

```js
const guard = guardConsent(booted.engine, {
  ...manifest.pq_trust,                       // { policy, peers }
  checker: 'https://checker.example/check',
  onVerdict: (info, verdict) => showInChat(info, verdict),
});
// guard.verdicts, guard.restore()
```

It wraps `engine.onConsent`: the site's own consent card is shown first; only after the visitor allows does it fetch and verify the peer (so consent still comes before contact). A refusal returns `"decline"`. `"always"` is downgraded to `"allow"` under `reverify: "every-call"` or after a warning, so the check runs again next time. MCP consent passes through unless the host is listed in `peers`. `peers[host]` may give `card`, `kids` and `networks`. Pass `pinStore` to pin peers that have no `kids` on first use.

The consent info only names the host, so the guard also wraps `engine.resolveRemote`: the runtime may only load the folder the verified card names (`card.site.base`) and only the networks whose files were hash-checked. `https://peer.example/other/agent-manifest.json` or an unlisted network on the same host throws before it is fetched, and the runtime shows the error. `guard.bindings` holds the per-host record.

## Limits (stated honestly)

- Time of check versus time of use: after an allow, the runtime fetches the manifest and network again. Default HTTP caching usually serves the same bytes, but a hostile peer could serve different bytes to the second request. Closing this needs an upstream runtime hook (see docs/ARCHITECTURE.md section 3).
- When we decline, the reference runtime tells the model "The user declined". The real reason is in the badge, `onVerdict` and the trace.
- Post-quantum identity only holds when the caller pins key ids (`kids`, `pq_trust.peers[host].kids`, or a TOFU pin store), as the demo buyer does. Unpinned, a valid card is only a `warn`.
- TOFU trusts whatever key the first visit sees, and a `localStorage` pin is per browser profile.
- Rotation proves continuity; it does not revoke a leaked key. Someone holding an old key can sign a handover to a key of their own (a fork). A verifier that still pins the old kid accepts that fork while the handover is inside its `notAfter` window (at most 90 days); pin stores ratchet to the new kid as soon as they see the real rotation, which closes it for them.
- `@noble/post-quantum` (ML-DSA-65) has not been independently audited yet; `@noble/curves` and `@noble/hashes` have. The hybrid AND means a flaw in one algorithm alone does not let a card be forged. JavaScript cannot guarantee constant-time code; verification only handles public data.
- The browser cannot see the TLS key exchange group. The TLS row comes from the checker service and is only as trustworthy as that service.

## Build and test

```sh
npm run build          # dist/pq-agent-trust.js, .min.js (ESM) and pq-agent-badge.min.js (classic script)
npm test               # node --test: verification, consent guard, badge row model
npm run test:browser   # headless Chrome smoke test of both bundles (needs puppeteer-core + Chrome)
```

The build uses esbuild 0.28.2 (installed, or through `npx`). Sizes on Dec 10 2026: ESM minified 104.7 KB (37.1 KB gzip), classic script 105.1 KB (37.3 KB gzip), of which about 60 KB is the noble crypto.

The browser test serves fictional peer sites from one loopback origin, signed at runtime with fresh keys (nothing stored). Set `PUPPETEER_MODULE=/abs/path/to/node_modules/puppeteer-core` if puppeteer is not installed in the repo, and `CHROME_PATH` if Chrome is not in a standard place. Pass `--shots <dir>` to save light and dark screenshots. Without a browser it prints `SKIP` and exits 0.

## License

Apache-2.0. The bundles include `@noble/post-quantum`, `@noble/curves` and `@noble/hashes` (MIT).
