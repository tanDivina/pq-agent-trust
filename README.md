# PQ Agent Trust

A post-quantum trust layer for the open agentic web. Before one website's agent loads another
site's agent network, it checks a **PQ Agent Card**: a discovery document signed with a hybrid
signature (Ed25519 + ML-DSA-65, NIST FIPS 204) that binds the SHA-256 of the peer's
`agent-manifest.json` and `.network.json` files. A tampered, re-signed, copied or classical-only
peer is refused before its instructions reach the caller's model, as long as the caller pins the
peer's key id (without a pin, a valid card is only a warning). A server-side checker reports whether
the peer's TLS uses the hybrid post-quantum key exchange X25519MLKEM768.

Entry for the [Open Agentic Web Challenge](https://cognizant-agenticweb.devpost.com/)
(Cognizant, MIT NANDA, Mozilla, AWS), track 2: technology components, topic "identity and trust".


## Live demo

- Buyer site (start here, press **Ask the suppliers**): https://pqtrust.hero-apps.com/
- Check any agent site: https://pqtrust.hero-apps.com/check.html
- Suppliers: https://pqtrust-isla.vercel.app/ (verified), https://pqtrust-quick.vercel.app/ (tampered, refused), https://pqtrust-oldmill.vercel.app/ (classical only, refused)
- Readiness checker API: https://pqcheck-18730137778.us-central1.run.app/check?url=https://cloudflare.com/ (MCP: `POST /mcp`)

Demo cards are valid until 2027-02-01.

## Why

Agents on the open agentic web fetch and run other sites' agent networks. The identities they
rely on (TLS certificates, classical signatures such as Ed25519 or ECDSA) can be forged by a
large quantum computer running Shor's algorithm. NIST published ML-DSA (FIPS 204) and ML-KEM
(FIPS 203) on Aug 13 2024, and NIST IR 8547 plans to deprecate quantum-vulnerable public-key
algorithms after 2030 and disallow them after 2035.

Our own probe on Dec 10 2026 (see `checker/README.md`) shows the channel is already moving:
cloudflare.com and www.google.com negotiate X25519MLKEM768, github.com and amazon.com do not. The
identity layer has not moved: every certificate we saw was still RSA or ECDSA, and no entry in the
challenge's list of agentic websites (commit a83e23a) uses ML-DSA. PQ Agent Trust fills that gap.

## What is in the repo

| Path | What it is |
| --- | --- |
| `packages/core/` | Pure JS (ESM): RFC 8785 JCS canonicalization, hybrid Ed25519 + ML-DSA-65 card signing and verification, key id, expiry, key rotation handover. No DOM. |
| `packages/web/` | `<pq-agent-badge>` web component, `verifyPeer` / `trustPeer` for agents, and `guardConsent`, which wraps the reference runtime's `engine.onConsent`. Uses `packages/core`. |
| `checker/` | Go service: `GET /check?url=` returns a `pq-agent-trust/readiness/v1` report (PQ key exchange, TLS versions, certificate, HSTS, agent artifacts, score, grade); `POST /mcp` exposes the same check as an MCP tool. SSRF guarded. |
| `demo/` | Four open agentic websites built with the challenge's `agentify-website` skill: a buyer and three cacao suppliers (honest, tampered, classical-only). Uses `packages/web`. |
| `docs/` | `CHALLENGE_SPEC.md` (rules and spec research), `ARCHITECTURE.md` (formats, algorithm, APIs). |
| `SPEC.md` | Shared contracts and contract notes between the packages. |

## Quickstart

Needs Node 22+, Go 1.26+ (tested with go1.27.5) and, for the browser tests, a local Chrome
(`CHROME_PATH` if it is not in the default place).

```sh
npm install          # workspaces: demo -> packages/web -> packages/core
npm run build        # web bundles, demo sites (keys made in demo/.keys/, cards signed), checker binary
npm test             # all Node tests (core, web, demo) + gofmt, go vet, go test (includes live TLS probes)
npm run test:offline # same without network tests
npm run e2e          # real checker + demo sites + headless Chrome, end to end
```

Run it by hand:

```sh
npm run start:checker   # checker on http://localhost:8090 (GET /check?url=https://cloudflare.com/)
npm run start:demo      # buyer http://localhost:8080/, suppliers http://127.0.0.1:8081-8083/
```

Open http://localhost:8080/ and press **Ask the suppliers**. No AI key is needed for the scripted
agents. `check.html` checks any agent site: the card in your browser, the TLS report from the
checker. Or `node scripts/e2e.mjs --keep` builds, tests, then leaves both running.

Use the badge on any page:

```html
<script type="module" src="pq-agent-trust.min.js"></script>
<pq-agent-badge origin="https://peer.example" require="pq-hybrid"></pq-agent-badge>
```

Guard a site built with the `agentify-website` skill (in its `site.js`):

```js
import { guardConsent } from "@pq-agent-trust/web";
guardConsent(engine, manifest.pq_trust); // the runtime's consent card first, then verification
```

## Architecture

```mermaid
flowchart LR
  subgraph Browser["Visitor's browser (caller site)"]
    RT["Reference runtime<br/>(nsDeploy, unchanged)"]
    GC["guardConsent<br/>packages/web"]
    VP["verifyPeer<br/>packages/web"]
    CORE["verifyCard<br/>packages/core<br/>Ed25519 + ML-DSA-65, JCS"]
    BADGE["pq-agent-badge<br/>web component"]
    RT -- "engine.onConsent(info)" --> GC
    GC -- "after visitor allows" --> VP
    BADGE --> VP
    VP --> CORE
  end

  subgraph Peer["Peer site (second origin)"]
    CARD["/.well-known/pq-agent-card.json<br/>hybrid signed"]
    MAN["agent-manifest.json"]
    NET["peer.network.json"]
  end

  CHK["checker (Go)<br/>GET /check, POST /mcp"]

  VP -- "1. fetch card" --> CARD
  VP -- "2. sha256 must match card" --> MAN
  VP -- "2. sha256 must match card" --> NET
  VP -. "3. optional transport check" .-> CHK
  CHK -- "TLS probes: X25519MLKEM768,<br/>classical, TLS 1.0-1.2" --> Peer
  GC -- "allow / decline" --> RT
  RT -- "only if allowed:<br/>load network" --> NET
```

Verification order (`docs/ARCHITECTURE.md` section 3): fetch the card, check both signatures,
key id, expiry, pinned key ids and rotation chain (`packages/core`), check that the card names
this host (a copied card fails), check that the card binds the exact manifest the runtime will
load and that its SHA-256 and each network file's SHA-256 match, optionally ask the checker about
TLS. Any failure gives `decline` to the runtime. A hybrid card with its ML-DSA signature removed
is `invalid` (downgrade), never `classical-only`.

## How it maps to the challenge spec (MVP Profile 0.3)

| Spec item | How this project uses it |
| --- | --- |
| 2.1 / 3.3 Open agentic website: manifest, resolved network JSON, runtime, chat UI, BYOK | Every demo site is built with the challenge's `agentify-website` skill (commit a83e23a), runtime copied unchanged, two-agent network, BYOK chat. `build_network.mjs --check` passes on every site with our optional `pq_trust` block; `check_partner.mjs` passes for all three suppliers from the buyer origin. |
| 3.2 Peer loading after consent | Our check runs inside `engine.onConsent`, after the runtime's own consent card, so nothing is fetched before the visitor allows it. A refused peer returns `"decline"` and the runtime never loads its network. "Always allow" is downgraded to a per-call allow when the policy re-verifies every call. |
| 3.2 Peer policy (`allowed_peers`, closed mode) | Kept as is. `pq_trust.peers` adds per-peer pinned key ids and network names. |
| 5 Peer networks are untrusted input | The tampered supplier adds an instruction that phishes for payment card numbers. The hash and signature checks stop it before the model sees it. |
| 6 Interoperability checks | Two-agent network, local site action, peer loaded from a second origin after consent, denied origin with a visible reason (refusals shown in chat and in a trace). |
| 7 "Versioning integrity and publisher terms: hashes, caller pinning, signatures, re-consent when published artifacts change" | This is the extension we build: signed hashes of the published artifacts, caller pinning by key id, key rotation, expiry, re-verification on every call. |
| Discovery (`.well-known`) | Card at `/.well-known/pq-agent-card.json`, optional pointer `pq_trust.card` in `agent-manifest.json`, and both card URLs listed in the reference build's `.well-known/nsdeploy.json` (`pq_agent_card`, `a2a_agent_card`). |
| 2.3 / A2A Agent Card (`/.well-known/agent-card.json`, JWS `signatures` over the JCS card) | Every hybrid demo site also publishes an A2A Agent Card signed by the same keys: two `AgentCardSignature` entries, `EdDSA` and `ML-DSA-65`, with the same `kid` (`packages/core` `signA2ACard` / `verifyA2ACard`). The checker classifies such a card as `pq-hybrid-claimed`. |

The official validation script was not yet in the challenge repo on Dec 10 2026 (HEAD still
a83e23a). Run it on every site when it lands.

## What works now, and what needs a deploy

Works locally, verified Dec 10 2026 (`npm test`, `npm run e2e`):

- All unit and integration tests: core 63, web 39, demo 19 Node tests; Go tests incl. local TLS
  servers with and without X25519MLKEM768, SSRF guards and MCP; headless Chrome badge smoke test.
- The scripted buyer agent verifies Isla Cacao (pq-hybrid), refuses Quick Cacao and Old Mill
  (classical-only under `require: pq-hybrid`), then signs an order draft. Under `classical-ok`,
  Old Mill becomes a warning. Quick Cacao is the realistic attack: someone who can edit files on
  the host added a phishing line and re-signed the card with their own keys. Both signatures
  verify; the buyer refuses it because the key is not the one it pinned (`trusted-kid`). An
  unpinned verifier only gets a warning for it. The weaker attack (edit the hash, keep the old
  signature) fails on the Ed25519 signature and is covered by tests.
- The runtime's real consent card in headless Chrome: Allow on the tampered supplier returns
  `decline`; Always allow on the honest one returns `allow`.
- The real checker against live hosts: cloudflare.com TLS 1.3, X25519MLKEM768, score 90,
  pq-partial (still accepts TLS 1.0/1.1); github.com X25519 only, score 40, classical. The cloud
  metadata address is blocked (403).
- `<pq-agent-badge>` on each supplier page, pinned to the buyer's key ids: verified, refused
  (invalid: key not pinned), refused (classical-only).
- Every card expires 2027-02-01 (`PQAT_CARD_EXPIRES`); the build fails if a card would expire
  before judging ends (2027-01-25). Each `dist/<site>/` gets a `.vercelignore`.

Only works after deploy:

- The transport check of the demo sites themselves: the checker refuses loopback and plain http,
  so locally it can only probe public hosts. On https hosts such as `*.vercel.app` it can.
- Cross-origin card checks of third-party sites from `check.html` need those sites to send CORS
  headers; most big sites have no card and no CORS, which the page reports as unreachable.
- The LLM assistant path needs a visitor's key (Otari or OpenRouter); it was tested by driving
  the consent hook, not with a real model.
- Deploying needs: one static host per demo site with the real https base URLs in
  `PQAT_BASE_*`, built after Nov 3 2026 so the fixed 2027-02-01 expiry is within the 90-day limit, keys kept outside
  the repo (`PQAT_KEY_DIR`), the checker hosted (Cloud Run or similar) and its URL in
  `PQAT_CHECKER`, then a `curl` check that key and script paths return 404 on every domain.

## Honest limits

- Post-quantum identity only holds when the caller pins the peer's key id
  (`pq_trust.peers[host].kids`, the badge's `kids`, or a TOFU pin store), as the demo buyer does.
  Without a pin, anyone who can serve files on the host, or impersonate it with a forged TLS
  certificate, can sign a fresh card with new keys; the verifier then says `warn`, not `allow`.
- Key rotation has no revocation. Someone holding a leaked old key can hand over to a key of
  their own (a fork). Verifiers that still pin the old kid accept it while the handover is inside
  its `notAfter` window (30 days by default, 90 at most); pin stores ratchet to the new kid as soon
  as they see the real rotation, which closes it for them.

- `@noble/post-quantum` is open source and our tests run NIST ACVP ML-DSA-65 vectors, but the
  library says it has not been independently audited.
- After our check passes, the reference runtime fetches the peer's files again. A hostile host
  could serve different bytes the second time. Closing that needs a hook in the runtime.
- On refusal the model only hears "The user declined"; the reason is shown to the visitor.
- The checker grades the connection, not the certificate: public CAs do not issue ML-DSA TLS
  certificates yet.

## License

Apache License 2.0, see `LICENSE` and `NOTICE`. The vendored `agentify-website` skill and
runtime are Apache-2.0 from github.com/cognizant-ai-labs/agentic-web. The @noble crypto
libraries are MIT.
