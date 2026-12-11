# Open Agentic Web Challenge: what the rules and the spec require

Research date: Dec 10 2026. Spec repo read at commit `a83e23a` (github.com/cognizant-ai-labs/agentic-web,
committed Dec 10 2026 15:01 PST). Re-read both the rules page and the repo before submitting: the repo README says
"This repository is actively evolving and its content changes frequently."

## 0. Source status (read this first)

| Source | How it was read | Confidence |
| --- | --- | --- |
| Spec: `docs/worldwide_agentic_web_mvp_spec.md` (MVP Profile 0.3, 18 Nov 2026) | `git clone`, read in full | High (primary) |
| Repo README, examples, `skills/agentify-website/` runtime and scripts | `git clone`, read the relevant files | High (primary) |
| worldwideagenticweb.org (challenge home) | fetched | High (primary) |
| Devpost overview, `/rules`, `/resources`, `/updates` | **Not read directly.** Devpost returned HTTP 403 to the fetch tool, and a browser-UA `curl` was blocked by this session's permissions | Medium: details below come from search snippets of `/rules` plus two entrants' rules digests (see sources) that agree with each other |
| NANDA AgentFacts | NANDA "Quilt of Registries and Verified AgentFacts" v0.3 paper (MIT license repo) | Medium: the paper is a draft, and the field list is not a frozen schema |
| NANDA Index API (`api.nandaindex.org/docs`) | Swagger UI only, no machine-readable spec found | Low |

**Action for Dorien (or Antigravity in Chrome):** open https://cognizant-agenticweb.devpost.com/rules and confirm
the four items marked UNVERIFIED below: Panama eligibility, any license rule, the exact video wording, and the prize
table. Paste the rules text into `docs/RULES_SNAPSHOT.md` so the team works from the primary text.

## 1. Challenge facts

| Item | Value | Source |
| --- | --- | --- |
| Hosts | Cognizant (with Cognizant AI Lab); supporters MIT Project NANDA, Mozilla (Otari), AWS (logo only, no stated role) | worldwideagenticweb.org |
| Deadline | **Jan 11 2027, 16:00 UTC** (11:00 EST / 08:00 PST). Entries stay editable until the deadline | Devpost form text quoted in an entrant's browser log |
| Judging | Jan 11 to Jan 18 2027; winners around Jan 19 2027, announced at the WEF Annual Meeting in Davos | entrants' digests + press release |
| Prizes | $10,000 cash: 1st $5,000, 2nd $3,000, 3rd $2,000, plus Otari credits and swag; one separate employee prize. Press materials say a "$13,000 builder event" in total (UNVERIFIED split) | two entrants' digests agree; worldwideagenticweb.org FAQ says $13,000 |
| Tracks | Track 1: agentifying existing websites. Track 2: technology components. Topic areas named: agent discovery, **identity and trust**, interoperability, transactions, negotiation, governance and policy tooling, real-world applications | worldwideagenticweb.org |
| Registered | 5,157 per Dorien's brief (an entrant counted 3,747 on Dec 6) | Dorien's paste; replay-receipt README |
| Submission period | Nov 11 2026 to Jan 11 2027. Existing projects allowed only if significantly updated in this period | entrant digest of `/rules` |

### 1.1 Judging (two stages)

- **Stage One, pass/fail:** the project must be a **conforming open agentic website** under the spec (MVP Profile
  0.3). Quoted from `/rules` (search snippet): "All Submissions that pass Stage One will be evaluated in Stage Two
  based on equally weighted criteria, at the sole and absolute discretion of the judges."
- **Stage Two, four criteria, equal weight (25% each):**
  1. **Technological Implementation:** "how well is the project built, and how effectively does it use the open
     agentic web specification?" (quoted from the Devpost page via search snippet)
  2. **Design**
  3. **Potential Impact** (an aggregator adds: impact for a real audience, including tools shared with the community)
  4. **Quality of the Idea:** "a creative, non-obvious use of an open agentic website" (quoted via search snippet)
- Ties: judges vote on tied entries; one digest says tie-break follows the criteria order.

### 1.2 What to submit (Devpost form, 5 steps)

From an entrant's step-by-step log of the real form (Dec 6 2026) plus the rules digests:

1. Project name (60 chars), elevator pitch (200 chars), thumbnail.
2. "About the project" (markdown story), "Built with" tags, "Try it out" links (site + **public repo**), image
   gallery, **video demo link**.
3. "For judges and organizers": **"URL to your (public) open agentic web site" (required)**, **"Screenshot of your
   website" (required file)**, optional tools URL + description (use this for our reusable components: library,
   web component, checker), optional zip.
4. Finalization: reminder of "working demo URL, public video up to 2 minutes, and a description of how the project
   follows the open agentic web specifications". Terms checkbox, Submit.

Video rules (from two independent digests of `/rules`):

- **Under 2 minutes**, **public on YouTube**, shows the project **running in a browser**.
- **The entrant explains it, not AI-generated.** One digest: "the rules require the entrant to explain the project
  and forbid an AI-generated explanation"; another: "entrant explaining on camera (not AI generated)".
- **Consequence for us:** the `hackathon-video` pipeline (cloned ElevenLabs voice, ~3:00) does NOT fit this
  challenge. Dorien records her own voice (and face, to be safe), cut to under 2:00. AI captions and overlays are
  fine; AI narration is not.

Other required text: a description of how the project follows the spec. If Otari is used: the Otari account email
plus one sentence on a problem faced while using it (digest; UNVERIFIED wording).

### 1.3 Eligibility (UNVERIFIED, must check)

- Individuals at the age of majority, teams and organizations; sponsor and partner employees excluded from the main
  prizes (one employee prize exists).
- Country exclusions differ between sources: one entrant digest lists Brazil, Quebec and sanctioned jurisdictions; an
  unidentified Google Doc (not tied to this challenge) lists Italy, Brazil, Quebec and Mexico. **Panama is not named
  in any source seen, but the official list was not read.** Dorien lives in Panama and her LLC is US-based: confirm
  which applies (individual entrant = residence) on `/rules` before submitting.

### 1.4 Open source and license

- The spec repo, its runtime (`skills/agentify-website/runtime/LICENSE.txt`) and the examples are **Apache-2.0**.
  Our SPEC.md choice of Apache-2.0 matches, and keeps the copied runtime's license intact.
- worldwideagenticweb.org states no license rule. The "everything must be open source" in Dorien's brief should be
  confirmed on `/rules` (UNVERIFIED). An unidentified rules-like doc says work must be the entrant's own "or work
  licensed under the open source Apache license".
- Dependencies: `@noble/post-quantum` 0.8.0 (MIT), `@noble/curves` 2.5.0 (MIT), NANDA AgentFacts paper repo (MIT).
  All compatible with Apache-2.0.
- **Honest-claims note:** `@noble/post-quantum` says "The library has not been independently audited yet" (self-audited
  at 0.6.1, Apr 2026; independent ACVP reproducibility study against 0.7.0, not an audit). SPEC.md calls the crypto
  "audited"; do not use that word for the PQ library in README, Devpost or the video. Say "open-source, self-audited,
  tested against NIST ACVP vectors" only if our own tests run those vectors.

## 2. The spec (MVP Profile 0.3), what conformance means

Spec: `docs/worldwide_agentic_web_mvp_spec.md`, "MVP Profile 0.3 | 18 November 2026 | Cognizant AI Lab". The
challenge home and README both say entries "must follow" it.

### 2.1 An open agentic website contains (README, verbatim)

- "a publicly accessible `.json` file that describes an agent network and its capabilities"
- "a `runtime` that can run the agent network in the browser"
- "an interface that allows users to interact with the agent network"
- "an interface that allows users to configure the LLM and keys to use"

Key principles (README): networks are JSON configuration, not code; executed in the browser "without any specific
server-side code"; users choose LLM provider and key so "the site host does not pay for LLM calls"; networks
reference other networks by URL; networks can call MCP and WebMCP tools.

### 2.2 Three tenets (spec sections 2 to 4)

1. **Common representation:** Neuro SAN agent-network HOCON data model; publish a fully resolved JSON
   (`<network>.network.json` by convention). Minimum content: network name, description, front agent; each agent has
   `name`, `function.description`, `function.parameters` (JSON Schema), `instructions`, `tools`. Must be declarative
   data; no local includes or env substitutions.
2. **Browser execution:** JavaScript runtime (reference: nsDeploy, copied as `skills/agentify-website/runtime/`)
   parses and validates, runs the agent loop, supports MCP as baseline tool interface, local site actions with
   validation and user confirmation for writes, bounded execution, fail-closed errors.
3. **Pluggable inference:** site default router/model and optional BYOK. The key stays in the browser and is never
   sent to peers. Hosted Otari (`https://api.otari.ai/api/v1`, default model `alibaba/qwen3.8-flash` in examples) and
   OpenRouter allow browser CORS.

### 2.3 Minimum public files (spec 3.3, verbatim table summarised)

| Resource | Required content | Hosting rule |
| --- | --- | --- |
| `agent-manifest.json` | "One or more networks with name, front_man, and hocon; top-site LLM router metadata; peer policy; optional brand, MCP, linking, deployment, action, theme, and coded-tool metadata" | Public GET from the derived site base; CORS enabled for callers |
| Network definition | Resolved Neuro SAN network as JSON | Public GET at the location the manifest declares; CORS for cross-origin |
| `links.json` | Publisher-owned map of symbolic peer names to peer-network URLs | Public GET |
| Optional coded-tool bundle | JS module + optional SRI digest | Isolated Web Worker if executed |

Optional discovery metadata: "A publisher MAY expose site identity and exported-network metadata under
`.well-known/nsdeploy/`." The reference build writes `.well-known/nsdeploy.json` (copy of `linking`) and
`.well-known/nsdeploy-agent.json` (copy of `agent_mcp`). Spec: "A site MAY separately publish an A2A Agent Card at
`/.well-known/agent-card.json` for A2A interoperability; this version's nsDeploy loader does not consume that card."

### 2.4 How discovery and peer loading work (spec 3.2)

- A peer is addressed by URL: `<site base>/<network name>`, e.g. `https://peer.example/agents/transit`. The runtime
  fetches `<site base>/agent-manifest.json`, picks the network whose `name` matches exactly (fails otherwise), then
  fetches the `hocon` URL from that entry and validates it. **No central registry is required.**
- Consent: before each third-party contact the runtime must show the destination origin and purpose and get
  approval. The reference runtime asks through `engine.onConsent(info)` with
  `info = { kind: "network"|"mcp", phase?, peerLabel, peerOrigin (host only, no scheme or path), requestText, est }`
  and expects `"allow" | "always" | "decline"`. The consent card is shown **before** any fetch to the peer.
- Policy: `allowed_peers` + `peer_policy.mode: "closed"` in the caller manifest; the runtime refuses other origins.
- Peer network definitions "MUST be treated as untrusted input to the caller's inference model" (spec 5).

### 2.5 Interoperability checks a conforming entry should be able to demonstrate (spec 6, verbatim list)

- Publish a two-agent HOCON network and a manifest from an ordinary HTTPS web host.
- Load and run that network in a browser with the site's published default router and model; if BYOK is offered,
  also demonstrate the user-selected path.
- Call an internal agent and at least one grounded capability through MCP or a registered local site action.
- After user approval, load an exact named network from a second origin and run it locally in the caller's browser.
- When a user key is active, show that the second site never receives it and cannot change the caller's router.
- Show that private context is absent at the peer unless a named field is explicitly allowed.
- Stop an invalid network, a composition cycle, an over-budget request, and a denied origin with visible errors.

### 2.6 Where the spec invites our idea (spec 7, verbatim)

- "Versioning integrity and publisher terms: Profile fields, hashes, caller pinning, signatures, licensing,
  attribution, and re-consent when published artifacts change."
- "A2A discovery and hosted execution: Standard Agent Cards, registries, authenticated remote agents..."
- "Additional work includes ... registries and search, identity and reputation, ... conformance tests, consent
  policies ..."

So signed, hash-pinned agent artifacts are an explicitly listed extension, not a side quest.

### 2.7 Testing tools (README)

- "A validation script will be in this repo before the challenge deadline." Not there at `a83e23a`. **Watch the repo
  and run it** once it lands.
- Until then: `skills/agentify-website/scripts/build_network.mjs --check`, `serve_site.mjs` (serves with the CORS
  headers a real host should send) and `check_partner.mjs <url> [--origin <caller>]`. Node 22+.
- Static reading of `build_network.mjs` and the runtime (`engine.js`, `remote.js`): neither rejects unknown top-level
  manifest fields, so an extra `pq_trust` block should not break Stage One. Not run yet (see open issues).

## 3. Related formats we align with

### 3.1 A2A Agent Card (A2A spec 1.0.0)

- Path: `https://{server_domain}/.well-known/agent-card.json`.
- Required fields: `name`, `description`, `supportedInterfaces`, `version`, `capabilities`, `defaultInputModes`,
  `defaultOutputModes`, `skills`.
- `signatures`: array of `AgentCardSignature { protected, signature, header? }`, JWS (RFC 7515). Payload = the card
  without `signatures` and without default-valued properties, canonicalized with **RFC 8785 (JCS)**. Protected header
  must have `alg` and `kid`, should have `typ: "JOSE"`, may have `jku`.
- JOSE names that fit our keys: `EdDSA` (Ed25519) and `ML-DSA-65` (draft-ietf-cose-dilithium, key type `AKP`; IANA
  JOSE registration made, RFC status to confirm). So a hybrid card can be expressed in A2A as two entries in
  `signatures`.

### 3.2 NANDA AgentFacts (paper v0.3, draft)

- Registry returns a signed `AgentAddr`: `agent_id`, `agent_name` (URN, e.g. `urn:agent:salesforce:starbucks`),
  `facts_url` / `primary_facts_url`, `private_facts_url`, `adaptive_resolver_url`, `ttl`, `signature`.
- AgentFacts: JSON-LD, hosted at e.g. `https://example.com/.well-known/agent-facts`. Top-level areas: `id`,
  `agent_name`, `label`, `description`, `version`, `documentationUrl`, `jurisdiction`, `provider {name, url, did}`,
  `endpoints {static[], rotating[], adaptive_resolver}`, `capabilities {modalities, streaming, batch,
  authentication}`, `skills[] {id, description, inputModes, outputModes, ...}`, `evaluations`, `telemetry`,
  `certification {level, issuer, issuanceDate, expirationDate}`.
- Signing: W3C Verifiable Credentials v2 in the paper. No algorithm is fixed; no PQ algorithm is mentioned.
- NANDA Index (nandaindex.org): registration via an agent prompt and an email code, identifiers like
  `urn:air:moonbakery39.com:agent:orders`. No public machine-readable API spec found. Registering our demo agents is
  optional and needs Dorien (email code).

## 4. Competitive landscape (from `docs/agentic_websites.md`, 112 listed sites at `a83e23a`)

Trust and verification is a crowded lane. Closest entries:

| Entry | What it does | How we differ |
| --- | --- | --- |
| NandaSeal Trust Studio (`cocvn157.github.io/nanda-seal`) | Signs `agent-manifest.json` + `.network.json` hashes as "AgentFacts" with Web Crypto **ECDSA P-256**, `<nanda-seal>` badge web component, detects 1-byte tampering | Same shape of idea, classical only, public key embedded in the signed file (no key continuity). Ours: hybrid ML-DSA-65 + Ed25519, kid pinning and rotation handover, refusal wired into the runtime consent hook, TLS readiness |
| AgentGuard | Security auditor incl. ECDSA P-256 attestation verifier | Classical |
| SVA Open Agentic Web Node | Ed25519 + RFC 6962 Merkle receipts | Classical |
| Gatehouse, Agent Atlas, TrustDesk, Knot Verified, RungLab Trust Peer, FactGate | Directories, conformance checks, passports | Not cryptographic identity; no PQ |

A text search of the list and the whole repo for ML-DSA, Dilithium, ML-KEM, Kyber, post-quantum and PQC found
**no match** on Dec 10 2026. Post-quantum is our open lane. Name collision to avoid: "TrustDesk" is taken.

## 5. Facts for the story (sourced; re-check before quoting)

- FIPS 204 (ML-DSA) and FIPS 203 (ML-KEM): NIST, published Aug 13 2024.
- NIST IR 8547 final (reported Oct 27 2026 by Help Net Security and the Cloud Security Alliance): quantum-vulnerable
  public-key algorithms deprecated after 2030 and disallowed after 2035. Quote the NIST document itself, not the
  press, in the video.
- Go `crypto/tls`: "From Go 1.24, the default includes the X25519MLKEM768 hybrid post-quantum key exchange"; from Go
  1.26 also SecP256r1MLKEM768 and SecP384r1MLKEM1024 (pkg.go.dev, go1.27.5 docs). Local toolchain: go1.27.5.
- Our own probe, Dec 10 2026, OpenSSL 4.1.0 with `-groups X25519MLKEM768` only:
  negotiated X25519MLKEM768 on vercel.com, `*.vercel.app`, `*.pages.dev`, `*.github.io`, api.otari.ai,
  openrouter.ai, worldwideagenticweb.org, nandaindex.org, devpost.com, cognizant.com. Handshake failure (no PQ group)
  on github.com and hero-apps.com (cPanel). Every certificate seen was still RSA or ECDSA.
  **Story:** on the big hosts the channel is already quantum-safe; the identity layer (certificates, agent cards,
  manifest signatures like NandaSeal's ECDSA) is not. That is exactly the gap PQ Agent Trust fills.

## Sources

- https://github.com/cognizant-ai-labs/agentic-web (README, spec, examples, skill runtime) at commit a83e23a
- https://worldwideagenticweb.org/
- https://cognizant-agenticweb.devpost.com/ and /rules (search snippets only, not read directly)
- https://github.com/maximkone/replay-receipt (README rules digest, browser-log.md of the Devpost form)
- https://github.com/jinhan914/director-network (README rules digest)
- https://github.com/aidecentralized/NANDA-Quilt-of-Registries-and-Verified-AgentFacts (v0.3 paper)
- https://nandaindex.org/
- https://github.com/a2aproject/A2A/blob/main/docs/specification.md
- https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/
- https://pkg.go.dev/crypto/tls
- https://www.helpnetsecurity.com/2026/10/28/nist-post-quantum-cryptography-migration-roadmap/
- https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/
- npm registry metadata for @noble/post-quantum 0.8.0 and @noble/curves 2.5.0
