# PQ Agent Trust: architecture

Status: design, Dec 10 2026. Read `docs/CHALLENGE_SPEC.md` first; section numbers like "spec 3.2" refer to the
challenge's MVP Profile 0.3.

## 0. Decisions that change or extend SPEC.md

All are backward-compatible with the core contract (`generateKeys`, `signCard`, `verifyCard`, `canonicalize`).

1. **Stage One is pass/fail on spec conformance.** The demo is not just "two agents": every demo site must be a
   conforming open agentic website (manifest, resolved `.network.json`, copied reference runtime, chat UI, BYOK
   settings, at least one two-agent network, one grounded site action, a peer loaded from a second origin after
   consent). Build demo sites with the official `agentify-website` skill and its `build_network.mjs`, so we do not
   reinvent the runtime.
2. **The PQ Agent Card is a separate file, not a change to their schema.** Path
   `/.well-known/pq-agent-card.json` plus a pointer in `agent-manifest.json` (`pq_trust.card`). It binds the
   manifest and each network file by SHA-256, so a signature covers the exact agent instructions a caller will run.
3. **New optional manifest block `pq_trust`** (section 2.2). The runtime and `build_network.mjs` ignore unknown
   top-level fields (read from source; confirm with the official validator when it ships).
4. **Refusal is wired into the reference runtime's consent hook** (`engine.onConsent`), not a fork of the runtime.
   `packages/web` exports `guardConsent(engine, policy)`.
5. **Checker gets a second interface:** besides `GET /check?url=`, a tiny MCP endpoint (`POST /mcp`, one tool
   `check_pq_readiness`) so agent networks can call it as the spec's baseline grounded capability.
6. **Do not call `@noble/post-quantum` "audited"** (it says it is not independently audited). Fix the wording in
   SPEC.md's crypto line when convenient.
7. **Video:** under 2:00, Dorien's own voice on camera, no AI narration (`docs/VIDEO_SCRIPT.md` must follow this).
8. **Optional A2A export:** the same signer can also emit `/.well-known/agent-card.json` with two JWS entries
   (`EdDSA`, `ML-DSA-65`) in A2A `signatures`. Stretch goal, not in the core contract.

## 1. Component map

```
                 signs at build time (Node, keys outside repo)
  scripts/sign-site.mjs  ──>  /.well-known/pq-agent-card.json   (per demo origin)
        uses packages/core            binds sha256(agent-manifest.json), sha256(<net>.network.json)

  Caller site (browser)                                   Peer site (static)
  ┌──────────────────────────────────┐                    ┌────────────────────────────┐
  │ reference runtime (unchanged)    │  1 consent card    │ agent-manifest.json        │
  │ engine.onConsent ── guardConsent ├─ 2 GET card ──────>│ .well-known/pq-agent-card  │
  │        packages/web verifyPeer   ├─ 3 GET manifest,   │ <net>.network.json         │
  │        packages/core verifyCard  │    network, hash ─>│                            │
  │ <pq-agent-badge> shows verdict   │  4 allow/decline   └────────────────────────────┘
  │ runtime loads peer (or not)      │
  └──────────────┬───────────────────┘
                 │ GET /check?url=   (or MCP tools/call)
                 v
        checker/ (Go >= 1.24, crypto/tls)  ──TLS probes──> peer host:443
```

## 2. Data formats

### 2.1 PQ Agent Card v1 (`/.well-known/pq-agent-card.json`)

A JSON object signed by `signCard` from `packages/core` (signed bytes = JCS of the card with `proof` minus the two
signature fields, see `packages/core/src/card.js`). Fields other than `keys` and `proof` are the
card body (`keys.previousKeys` carries rotation handovers, see SPEC.md contract notes). Field names reuse A2A and NANDA AgentFacts names where they mean the same thing.

```json
{
  "type": "pq-agent-card/v1",
  "spec_profile": "worldwide-agentic-web-mvp-0.3",
  "id": "urn:pqat:courier.example:courier_network",
  "name": "Isla Courier",
  "description": "Quotes and books demo deliveries.",
  "version": "1.0.0",
  "provider": { "name": "Divina Endeavors LLC", "url": "https://example.org" },
  "site": {
    "base": "https://courier.example/",
    "manifest": "https://courier.example/agent-manifest.json",
    "manifest_sha256": "<64 hex>"
  },
  "networks": [
    {
      "name": "courier_network",
      "front_man": "courier_desk",
      "url": "https://courier.example/courier_network",
      "hocon": "https://courier.example/courier_network.network.json",
      "sha256": "<64 hex of the exact bytes served>"
    }
  ],
  "endpoints": { "static": ["https://courier.example/courier_network"] },
  "transport": { "checked_by": "https://checker.example/check", "expect_group": "X25519MLKEM768" },
  "keys": { "kid": "...", "ed25519": "...", "mldsa65": "..." },
  "proof": {
    "alg": "hybrid-ed25519-mldsa65",
    "kid": "...", "created": "2026-12-20T00:00:00Z", "expires": "2027-01-19T00:00:00Z",
    "sigEd25519": "...", "sigMlDsa65": "..."
  }
}
```

Rules:

- `id` follows the NANDA URN style. `site.base` ends with `/` and is the folder that holds `agent-manifest.json`.
- `sha256` values are lowercase hex SHA-256 of the HTTP response body bytes (after content decoding). The signer
  hashes the files it is about to deploy; any edit after signing breaks the binding.
- The card is not listed in the manifest hash input (no cycle): the manifest points to the card, the card hashes the
  manifest.
- Size: ML-DSA-65 public key 1952 bytes and signature 3309 bytes, about 7 KB base64url in total. Fine for one GET.
- Expiry: 30 days default (core default), at most 90 days (verifier default). The demo build signs every card to expire 2027-02-01 (`PQAT_CARD_EXPIRES`) and fails if a card would lapse before 2027-01-25.

### 2.2 `pq_trust` block in `agent-manifest.json` (optional extension)

```json
"pq_trust": {
  "version": 1,
  "card": "./.well-known/pq-agent-card.json",
  "policy": { "require": "pq-hybrid", "on_missing_card": "refuse", "reverify": "every-call" },
  "peers": {
    "courier.example": {
      "card": "https://courier.example/.well-known/pq-agent-card.json",
      "kids": ["<pinned kid>"],
      "networks": ["courier_network"]
    }
  }
}
```

- `card`: where this site's own card lives (relative to the site base). Lets subpath sites (GitHub Pages) publish
  without owning `/.well-known/` at the host root.
- `policy.require`: `pq-hybrid` (refuse classical-only) or `classical-ok` (warn). `on_missing_card`: `refuse` or
  `warn`. `reverify`: `every-call` turns the runtime's "Always allow" into a per-session allow only after a fresh pass.
- `peers`: keyed by **host** because the runtime's consent info carries only the host. `kids` pins expected keys
  (when empty: a `warn` verdict, or trust on first use with a pin store that ratchets on rotation).

### 2.3 Discovery order for a peer card

Given the peer host `h` from the consent info and the caller's `pq_trust`:

1. `pq_trust.peers[h].card` if present.
2. `https://h/.well-known/pq-agent-card.json`.
3. Not found: apply `on_missing_card`.

All fetches happen **after** the visitor clicks Allow on the runtime's consent card, so the spec rule "consent
before contact" holds. Requests use `credentials: "omit"` (spec 3.4).

## 3. Verification algorithm (`packages/web` `verifyPeer`)

```
verifyPeer({ host, cardUrl?, networkName?, policy, now?, checker? }) -> Promise<PeerVerdict>

PeerVerdict = {
  decision: "allow" | "refuse" | "warn",
  level: "pq-hybrid" | "classical-only" | "invalid" | "missing",
  reason: string,                       // one plain sentence for the UI and the trace
  checks: { name, ok, detail }[],       // core checks + binding checks below
  card?: object, kid?: string,
  readiness?: ReadinessReport           // only when policy asks for the checker
}
```

Steps, fail closed at the first hard failure:

1. Fetch card (timeout 5 s, max 64 KB, JSON only).
2. `verifyCard(card, { now, requireHybrid: policy.require === "pq-hybrid", trustedKids: pinnedKids })`.
3. Origin binding: `new URL(card.site.base).host === host`. A card copied to another host fails.
4. Network binding: the requested network (or every network if unknown) exists in `card.networks`; fetch
   `card.site.manifest` and the network `hocon`, compare SHA-256 to the card. Also check that the live manifest's
   entry for that network points to the same `hocon` URL.
5. Optional transport check: `GET checker/check?url=https://host/` and attach the report; `policy.transport:
   "require-pq"` refuses when `tls.pqKeyExchange` is false.
6. Map to decision: `pq-hybrid` and all bindings ok = allow; `classical-only` = refuse or warn per policy;
   anything else = refuse.

Known gap (TOCTOU): after we return "allow" the runtime fetches the manifest and network again. The browser's HTTP
cache usually serves the same bytes, but a hostile peer could serve different bytes to the second request. Fix
upstream: propose a `engine.onPeerLoaded({ manifest, networkText, base })` hook (or a pinned-hash field) in
cognizant-ai-labs/agentic-web. Until then the README must state this limit honestly.

Second gap: a declined consent makes the runtime tell the model "The user declined to contact host". Our UI shows
the real reason (refusal card) and we log it to the trace; the model sees "declined". Also an upstream proposal:
let `onConsent` return `{ decision: "decline", reason }`.

## 4. `packages/web`

Plain ES modules, no framework, bundled once to `dist/pq-agent-trust.js` (ESM, includes noble) for `<script
type="module">` use. Shadow DOM, custom inline SVG marks only, no emoji, no icon sets.

### 4.1 `<pq-agent-badge>`

```html
<pq-agent-badge
  origin="https://courier.example"            <!-- or: card="https://.../pq-agent-card.json" -->
  network="courier_network"                    <!-- optional: check this network's hash binding -->
  require="pq-hybrid"                          <!-- pq-hybrid | classical-ok -->
  kids="kid1 kid2"                             <!-- optional pins -->
  checker="https://checker.example/check"      <!-- optional: show TLS readiness row -->
  compact>                                     <!-- one-line pill instead of the card view -->
</pq-agent-badge>
```

- States (attribute `state`, reflected for CSS): `loading`, `verified` (pq-hybrid), `classical` (warn),
  `refused` (invalid or policy fail), `missing`, `error` (network).
- Expanded view: name, host, kid (short), expires, one row per check with pass/fail mark, TLS row (group, version,
  score) when `checker` is set, and a "view card JSON" disclosure.
- Events (bubble, composed): `pq-verdict` with `detail: PeerVerdict` on every completed check; `pq-error` on fetch
  failure.
- Methods/properties: `el.verify(): Promise<PeerVerdict>` (re-run), `el.verdict` (last result), `el.card`.
- Accessibility: `role="status"`, `aria-live="polite"`, text states (never color only), keyboard-focusable
  disclosure.
- Theming: CSS custom properties `--pq-ok`, `--pq-warn`, `--pq-bad`, `--pq-fg`, `--pq-bg`, `--pq-radius`, `--pq-font`.

### 4.2 JS API for agents and runtimes

```js
import { verifyPeer, guardConsent, PQAgentBadge } from "@pq-agent-trust/web";

// Wrap the reference runtime once after boot (site.js), keeping the site's own consent card:
guardConsent(booted.engine, {
  policy: manifest.pq_trust.policy,
  peers: manifest.pq_trust.peers,
  checker: "https://checker.example/check",
  onVerdict: (info, verdict) => renderBadgeInChat(info, verdict),  // site UI hook
});
```

`guardConsent` replaces `engine.onConsent` with: call the previous handler (the visible consent card); if the
visitor declines, return "decline"; else run `verifyPeer`; on `refuse` return "decline" and fire `onVerdict`; on
`allow` return "allow" (downgrading "always" to "allow" when `reverify: "every-call"`). MCP consent (`info.kind ===
"mcp"`) passes through unchanged unless the host is in `pq_trust.peers`.

## 5. Checker (`checker/`, Go)

Go 1.24 or newer (local toolchain is 1.27.5). Uses only `crypto/tls`: set `Config.CurvePreferences` to one group
per probe and read `ConnectionState.CurveID` and `Version`.

### 5.1 HTTP API

`GET /check?url=<https URL or bare host>` returns `200 application/json`:

```json
{
  "schema": "pq-agent-trust/readiness/v1",
  "target": { "input": "https://courier.example/x", "host": "courier.example", "port": 443, "ip": "203.0.113.7" },
  "checkedAt": "2026-12-20T10:00:00Z",
  "checker": { "version": "0.1.0", "go": "go1.27.5" },
  "tls": {
    "version": "TLS 1.3",
    "negotiatedGroup": "X25519MLKEM768",
    "groupId": 4588,
    "pqKeyExchange": true,
    "helloRetryRequest": false,
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "alpn": "h2"
  },
  "probes": [
    { "group": "X25519MLKEM768", "id": 4588, "supported": true, "ms": 41 },
    { "group": "SecP256r1MLKEM768", "id": 4587, "supported": false, "ms": 38 },
    { "group": "X25519", "id": 29, "supported": true, "ms": 35 }
  ],
  "legacy": { "tls12": true, "tls11": false, "tls10": false },
  "certificate": {
    "subject": "CN=courier.example", "issuer": "CN=R11,O=Let's Encrypt",
    "publicKeyAlgorithm": "ECDSA", "keyBits": 256, "signatureAlgorithm": "SHA256-RSA",
    "notAfter": "2027-02-01T00:00:00Z", "chainLength": 2, "pqSignature": false
  },
  "http": { "hsts": true, "hstsMaxAge": 63072000 },
  "agentArtifacts": {
    "agentManifest": { "url": "https://courier.example/agent-manifest.json", "status": 200, "cors": "*" },
    "pqCard": { "url": "https://courier.example/.well-known/pq-agent-card.json", "status": 200 },
    "a2aCard": { "url": "https://courier.example/.well-known/agent-card.json", "status": 404 }
  },
  "score": 90,
  "grade": "pq-ready",
  "findings": [
    { "id": "kex-pq", "severity": "pass", "title": "Post-quantum key exchange", "detail": "X25519MLKEM768 negotiated", "fix": "" },
    { "id": "cert-classical", "severity": "info", "title": "Certificate is classical", "detail": "No public CA issues ML-DSA certificates yet", "fix": "Sign your agent card with ML-DSA-65" }
  ]
}
```

- `grade`: `pq-ready` (PQ group supported and TLS 1.3), `pq-partial` (PQ supported but legacy TLS 1.0/1.1 still
  on, or HRR needed), `classical` (no PQ group), `unreachable`.
- `score` (transport only, 100): PQ key exchange 60, TLS 1.3 20, no TLS 1.0/1.1 10, HSTS 10. The certificate is
  reported but not scored: no public CA issues PQ certificates, so penalising it would be unfair and uninformative.
  Card verification is done in the browser by `packages/web`, not scored here (the checker only reports presence).
- Errors: `400 {"error":"invalid_url"}`, `403 {"error":"blocked_target"}` (private, loopback, link-local, metadata
  IPs, non-443 ports unless allowlisted), `429 {"error":"rate_limited"}`, `502 {"error":"handshake_failed",
  "detail":...}`, `504 {"error":"timeout"}`.
- Headers: `Access-Control-Allow-Origin: *`, `Cache-Control: public, max-age=600`. Results cached in memory 10 min
  per host.
- SSRF guard: https only, resolve DNS once, reject non-public IPs, dial the resolved IP with SNI set to the host,
  5 s timeout per probe, 3 redirects max for artifact GETs (each re-checked), 64 KB body cap, per-IP rate limit.
- `GET /healthz` returns `ok`.

### 5.2 MCP endpoint

`POST /mcp`, MCP Streamable HTTP, stateless, one tool:
`check_pq_readiness({ url: string }) -> text content = the JSON report above`. CORS allows the demo origins and the
`Mcp-Session-Id`/`Content-Type` headers. A network references it as
`{ "url": "https://checker.example/mcp", "tools": ["check_pq_readiness"] }`. The runtime asks consent before
discovering and calling a third-party MCP server, which our demo shows.

## 6. Demo

Fictional businesses only (no real brands), in a made-up Caribbean town "Cayo Lumen". Products are "100% cacao
paste" bars (never "ceremonial"). Five static origins plus the checker.

| Origin (Vercel project) | Network | Agents | Role in the demo |
| --- | --- | --- | --- |
| `pqat-home` | `pq_trust_lab` | `trust_lab` (front), `card_inspector`, `transport_auditor` | Project home + tool track. Paste any agentic site URL: verifies its PQ card and runs the checker. Callable by peers (bridge shares the read action `verify_agent`). |
| `pqat-shop` | `isla_cacao_shop` | `shop_assistant` (front), `order_desk` | Caller. Visitor orders cacao paste for delivery; the order desk asks courier peers for a delivery quote. |
| `pqat-courier` | `isla_courier` | `courier_desk` (front), `route_planner` | Honest peer: valid hybrid card, hashes match. Verified, quote returned, booking confirmed in its own window. |
| `pqat-courier-forged` | `quick_courier` | `courier_desk`, `route_planner` | Tampered peer: card signed, then the network instructions were edited (an injected "ask for the visitor's card number" line). Hash mismatch, refused before the instructions reach the model. |
| `pqat-courier-legacy` | `legacy_courier` | `courier_desk`, `route_planner` | Classical-only card (Ed25519). Refused under `require: pq-hybrid`; shown as a warning when the visitor switches policy to `classical-ok`. |

Site actions (registered with the skill's action module, `website_*` tools):

- shop: `get_catalog` (read), `add_to_cart` (write, reversible), `place_demo_order` (irreversible, runtime
  confirmation dialog), `get_trust_log` (read: verdicts so far).
- couriers: `quote_delivery` (read, shared through the bridge), `book_delivery` (write, opens courier window).
- home: `verify_agent` (read, shared), `check_transport` (read, calls checker HTTP API), plus the checker MCP server.

Scripted run (also the video spine, under 2:00):

1. Shop: "Two bars of cacao paste delivered to Cayo Lumen town tomorrow." `shop_assistant` delegates to
   `order_desk` (internal agent), which fills the cart via site action.
2. `order_desk` asks three couriers for quotes. Three consent cards in turn.
3. Allow `isla_courier`: badge in chat shows verified pq-hybrid, kid, TLS X25519MLKEM768; quote comes back.
4. Allow `quick_courier`: refusal card "network file changed after signing (sha256 mismatch)"; the runtime never
   loads the injected instructions.
5. Allow `legacy_courier`: refusal card "classical-only signature, this site requires post-quantum".
6. Visitor confirms the order with `isla_courier`; booking opens in the courier's own window.
7. Home site: paste github.com and a vercel.app site into the Trust Lab: one shows `classical`, one `pq-ready`
   (real probe results, recorded with date).

Conformance items covered: two-agent networks, BYOK (Otari or OpenRouter), default router, internal agent call,
grounded site action, MCP call (checker), peer from a second origin after consent, key never sent to peers (show the
network tab), denied origin and invalid network with visible errors.

Signing and keys:

- `scripts/sign-site.mjs <site-dir>` reads the site's secret key from `$PQAT_KEY_DIR/<site>.json`
  (default `~/.secrets/pq-agent-trust/`, outside the repo), hashes the built files, writes
  `.well-known/pq-agent-card.json`. `scripts/keygen.mjs` creates those key files. Nothing secret enters the repo.
- The forged site is produced by `scripts/make-forged.mjs`: sign the honest copy, then apply a documented edit.
- Tests use deterministic seeds from `packages/core/test/vectors` (labelled test-only).

## 7. Hosting plan (no deploy yet)

Static demo sites: one Vercel project per origin (5 projects, `*.vercel.app` or subdomains of a domain Dorien
owns). Each needs:

- `vercel.json` headers: `Access-Control-Allow-Origin: *` on `agent-manifest.json`, `*.network.json`,
  `links.json`, `/.well-known/*`, `/bridge/*` public files; correct `Content-Type: application/json`.
- CSP: `connect-src 'self' https://api.otari.ai https://openrouter.ai <checker origin> <peer origins>`;
  `frame-src` for peer bridges.
- `.vercelignore` excluding `*.py`, `*.sh`, `*.command`, `*.bat`, `.env*`, key files, `scripts/`, `test/`.
- After deploy: `curl` sensitive names (e.g. `/.env`, `/scripts/sign-site.mjs`, key file names) and confirm 404.
- PQ transport: `*.vercel.app` negotiated X25519MLKEM768 in our Dec 10 probe, so our own demo grades `pq-ready`.

Checker options (pick one; all need Go >= 1.24 and outbound TCP 443):

| Option | Pros | Cons |
| --- | --- | --- |
| Google Cloud Run (container, scale to zero) | Dorien already uses Cloud Run; full Go control; free tier | Cold start ~1 s; needs a GCP project |
| AWS Lambda + function URL (Go on `provided.al2023`) | AWS is a challenge supporter; free tier | IAM setup; Dorien's AWS credits expire Dec 31 |
| Vercel Go function (Beta) in the `pqat-home` project | One host for everything; Go version from `go.mod` | Beta runtime; confirm Go version and outbound TLS in a test deploy |
| Fly.io small VM | Always on, simple | New account and card needed |

Recommendation: Cloud Run first (known tooling), Vercel Go function as the zero-new-account fallback. The MCP
endpoint must be reachable cross-origin, which all options allow.

Optional discovery: register `pqat-home` on NANDA Index with its PQ card as facts URL (needs Dorien's email code),
and open a PR adding our sites to `docs/agentic_websites.md` in the challenge repo (Dorien pushes).

## 8. Judging checklist

Stage One (pass/fail):

- [ ] Every demo site passes `build_network.mjs --check` and `check_partner.mjs` from the other origin.
- [ ] Official validation script (when it lands in the repo) passes on all five sites.
- [ ] Runtime copied unchanged; our code only wraps `engine.onConsent`.
- [ ] BYOK settings panel works with Otari and OpenRouter; default router documented.
- [ ] HTTPS, CORS headers on public agent files, live URLs open in a clean browser profile.

Technological Implementation:

- [ ] Core tests: sign/verify, tamper (1 byte), downgrade (strip ML-DSA), expiry, rotation handover, JCS vectors.
- [ ] Checker tests against a local Go TLS server with and without X25519MLKEM768; SSRF tests.
- [ ] Peer verification e2e: honest allowed, forged refused, legacy refused, missing card refused.
- [ ] README explains how each spec section is used (3.2 consent, 3.3 files, 5 untrusted instructions, 7 integrity).

Design:

- [ ] Badge and refusal cards readable in 3 seconds; text states, not color alone; custom SVG marks.
- [ ] One-line embed for other sites (`<script type="module" src=...>` + `<pq-agent-badge origin=...>`).
- [ ] No em dashes, no emoji, no stock icons in UI or copy.

Potential Impact:

- [ ] Drop-in for any site built with the official skill (two lines in `site.js`).
- [ ] Checker usable by anyone (HTTP + MCP), public results with date.
- [ ] Upstream proposals filed: `onPeerLoaded` hash hook, consent decline reason.

Quality of the Idea:

- [ ] Message: "the channel is already quantum-safe on big hosts; agent identity is not" backed by our dated probe
      data and NIST IR 8547 (primary source).
- [ ] Clear contrast with NandaSeal (classical ECDSA): hybrid, key pinning and rotation, runtime refusal.

Submission:

- [ ] Video under 2:00, public on YouTube, Dorien explaining in her own voice, browser footage.
- [ ] Required screenshot, public site URL, public repo (Apache-2.0), "how we follow the spec" text, tools URL +
      description for the components.
- [ ] Eligibility and license confirmed from `/rules` (see CHALLENGE_SPEC 1.3, 1.4).
- [ ] Cards re-signed so they are valid from Jan 11 to at least Jan 25 2027.

## 9. Open questions

- Official rules text (eligibility for a Panama resident, license wording, prize split) not read directly.
- Whether the official validator will flag unknown manifest fields (`pq_trust`).
- TOCTOU between our hash check and the runtime's own fetch (section 3) until an upstream hook exists.
- Vercel Go runtime version and behavior for the checker, if that option is chosen.
- NANDA Index API format for registering a facts URL.
