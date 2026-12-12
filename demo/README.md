# PQ Agent Trust demo

Four static open agentic websites in a fictional Caribbean town, Cayo Lumen:

| Site | Local URL | Network | Card |
| --- | --- | --- | --- |
| Cayo Lumen Chocolate Workshop (buyer) | http://localhost:8080/ | `cayo_cacao_buyer` (`buying_assistant` + `trust_officer`) | hybrid Ed25519 + ML-DSA-65 |
| Isla Cacao Cooperative | http://127.0.0.1:8081/ | `isla_cacao_supplier` (`supplier_desk` + `offer_clerk`) | hybrid, untouched: **verified** |
| Quick Cacao Traders | http://127.0.0.1:8082/ | `quick_cacao_supplier` | tampered, then re-signed with an attacker's keys: **refused** by the pinned key id |
| Old Mill Cacao | http://127.0.0.1:8083/ | `old_mill_cacao_supplier` | Ed25519 only: **refused** under `require: pq-hybrid`, warning under `classical-ok` |

The buyer's agent asks the suppliers for a price on 100% cacao paste. Before it contacts
one, it fetches the supplier's PQ Agent Card, checks both signatures with
`packages/core`, checks the pinned key id, checks that the card names that host, and
hashes the supplier's `agent-manifest.json` and `.network.json` against the card. A
trace panel shows every step.

The tampered supplier is a documented attack (`scripts/make-forged.mjs`): someone who can
edit files on that host added a line that phishes for payment card numbers to its network
file, put the new hash in the card, and re-signed the card (and the offer and A2A card) with
throwaway keys of their own. Both signatures are valid. The buyer refuses it anyway because
the card is not signed by the key it pinned for Quick Cacao (check `trusted-kid`), so it never
loads those instructions. An unpinned verifier, such as `check.html` for a host this site does
not pin, would only show a warning: that is why pins matter. `make-forged.mjs --hash-only` runs
the weaker attack (new hash, old signature), which fails on the Ed25519 signature.

Pins come from the build: `pq_trust.peers[host].kids` in the buyer manifest, and the same kids
in each site's `js/pqat-config.json`, which the check page and the supplier page badges use. In
the demo the supplier pages read pins from their own config for convenience; a real directory
would publish them from a host the supplier does not control.

## Run it

```sh
npm install                 # at the repo root (workspaces)
cd demo
npm run build               # keys in demo/.keys/ (gitignored), cards signed, networks built + checked
npm run serve               # four sites on loopback; add -- --log to print every request
```

Open http://localhost:8080/. The home page checks the three suppliers as it loads and
shows them side by side: what was done to each site, the verdict, the deciding check and,
for the tampered one, the planted line read from the file its host serves. **Ask the
suppliers** runs the exchange again with your quantity and policy. No AI key is needed for
that part. `check.html` checks any agent site: card verification in the browser plus the
TLS readiness report from `checker/` (start it with `PORT=8090 go run ./cmd/pqcheck serve`
in `checker/`, or set another URL on the page). When the checker is unreachable, the page
says so and shows no transport result.

## Three ways the trust check runs

1. **Scripted agents** (`src/agents.js`, no LLM): the Buyer agent signs a quote request
   with a session key made in the tab, verifies each supplier, the supplier agent verifies
   the request and quotes from its signed offer, the buyer re-checks the offer against
   the card's key and signs an order draft. Nothing is sent or charged.
2. **The reference runtime's assistant** (BYOK chat, from the challenge's
   `agentify-website` skill, copied unchanged into `vendor/` and each site's `runtime/`):
   `site.js` wraps `engine.onConsent` with `guardConsent` (`src/guard-consent.js`). The
   runtime's consent card comes first; nothing is fetched before the visitor allows it.
   A refused supplier returns `"decline"`, so the runtime never loads its network. The
   verdict appears in the chat and in the trace. "Always allow" becomes a per-call allow
   (`reverify: every-call`), so every call is verified again.
3. **Check any agent** (`check.html`): paste a site or network URL.

## Files

- `sites.config.mjs`: base URLs, ports, key folder, checker URL. Env overrides:
  `PQAT_BASE_BUYER`, `PQAT_BASE_ISLA`, `PQAT_BASE_QUICK`, `PQAT_BASE_OLDMILL`,
  `PQAT_CHECKER`, `PQAT_KEY_DIR`.
- `sites/buyer/`, `sites/supplier/` (one template, three suppliers from `suppliers.json`),
  `sites/shared/`.
- `src/`: browser code, bundled to `js/pqat.js` on every site. Verification and the
  consent guard come from `@pq-agent-trust/web` (which uses `@pq-agent-trust/core`):
  `verify-peer.js` and `guard-consent.js` are thin adapters that add the demo's option
  names, manifest-pointer card discovery, the trace and the trust log. `<pq-agent-badge>`
  is used on the supplier pages. Also `agents.js`, `trace.js`, `ui.js`.
- `scripts/make-card.mjs`: keys (`--keys-only`) and card signing. Card format:
  ARCHITECTURE.md 2.1, plus an `offers` list (see SPEC.md contract notes).
- `scripts/make-forged.mjs`, `scripts/build.mjs`, `scripts/serve.mjs`,
  `scripts/headless-run.mjs` (`--local-dist` checks a production build before deploy).
  A rebuild keeps each `dist/<site>/.vercel` link folder.
- `src/board.js`: the pure logic behind the home page's verdict board (deciding check,
  planted-line lookup, transport facts). The build writes what was done to each supplier
  into `js/pqat-config.json` (`scenarios`); verdicts are never written there.
- `../scripts/verify.mjs` (`npm run verify` at the root): the same verifier from a terminal.
- `vendor/agentify-website/`: the challenge skill (runtime, build and check scripts,
  templates) at cognizant-ai-labs/agentic-web commit `0fcb116` (Dec 11 2026), Apache-2.0
  (`vendor/agentify-website/LICENSE`).

## Tests

```sh
npm test                    # node --test: builds, serves, runs 13 end-to-end checks
npm run headless            # headless Chrome: demo, policies, runtime consent card, check page, supplier pages
node scripts/headless-run.mjs --checker http://localhost:8090/check   # also a real TLS report for cloudflare.com
```

## Deploying (not done yet)

Each `dist/<site>/` folder is a complete static site with a `vercel.json` (CORS on the
public agent files). Deploy one project per site, build with the real https base URLs in
the `PQAT_BASE_*` variables, so the cards, `allowed_peers`, partner URLs and pins match,
and check the expiry: every card, offer and A2A card expires at `PQAT_CARD_EXPIRES`
(default `2027-02-01T00:00:00Z`), and the build fails if that is before 2027-01-25 (judging) or
more than 90 days away (the verifier limit). Each `dist/<site>/` also gets a `.vercelignore`
(scripts, env files, keys). Keep keys outside the
repo for real deploys (`PQAT_KEY_DIR=~/.secrets/pq-agent-trust`). After deploying, `curl`
`/.keys/buyer.json`, `/.env` and `/scripts/make-card.mjs` on each domain and confirm 404.

## Honest limits

- After the check passes, the runtime fetches the supplier's files again; a hostile host
  could serve different bytes the second time (needs an upstream hook).
- On refusal the model only hears "The user declined"; the real reason is in the chat
  and the trust log, which the `trust_officer` agent reads.
- `@noble/post-quantum` is open source and tested here against NIST ACVP vectors, but
  not independently audited.
- Supplier prices are offers signed at build time: the suppliers' secret keys never reach
  a browser. The buyer's session key lives only in the tab.
- The runtime's consent card has an emoji in its title; it comes from the reference
  runtime, which the challenge says to copy unchanged.
- Locally the checker cannot probe the demo sites (it blocks loopback addresses).
- Businesses, products and prices are fictional demo data.
