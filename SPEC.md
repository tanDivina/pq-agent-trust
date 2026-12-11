# PQ Agent Trust: Open Agentic Web Challenge entry (working name)

Deadline: Jan 11 2027, 16:00 UTC (cognizant-agenticweb.devpost.com). Today: Dec 10 2026. Solo entrant: Dorien.
Hosts: Cognizant (+ Cognizant AI Lab), MIT NANDA, Mozilla, AWS. Everything must be open source.
Challenge: open-source building blocks for an agentic web: agents that run in the browser on existing web tech,
discover and connect with other agents, work across platforms. Suggested: agentify a website, a tool that helps
agents find or TRUST each other, or a reusable component.

## Idea
Agents will soon sign deals, pay, and hand each other data. The identities and channels they rely on use RSA/ECDSA/ECDH,
which a quantum computer breaks (Shor). Signed agent cards and agent traffic recorded today can be forged or decrypted later.
PQ Agent Trust gives the agentic web a post-quantum trust layer that works in today's browsers:
1. PQ Agent Card: an agent's discovery document (aligned with the challenge's minimum viable spec / NANDA AgentFacts,
   see docs/CHALLENGE_SPEC.md) signed with a HYBRID signature: Ed25519 + ML-DSA-65 (FIPS 204), canonicalized with
   JCS (RFC 8785), published at a well-known URL, with key rotation and expiry.
2. Verifier: pure-JS library + drop-in web component (<pq-agent-badge>) that fetches a card, verifies both signatures
   in the browser, and shows a trust verdict. Agents call the same library to decide whether to trust a peer.
3. Readiness checker: probes an agent's endpoint for post-quantum TLS (X25519MLKEM768 hybrid key exchange), cert
   algorithm, TLS version; returns a readiness report + score. Lives server-side (browsers cannot see the handshake group).
4. Demo: an agentified website plus two browser agents that discover each other, verify cards, refuse a tampered /
   classical-only peer, and complete a task.

## Layout
packages/core/       pure JS (ESM) sign/verify/canonicalize/keys, zero DOM deps, tests (node --test)
packages/web/        <pq-agent-badge> web component + browser verifier bundle (no framework required)
checker/             PQ TLS readiness checker service (language per research: Go 1.24+ has X25519MLKEM768 in crypto/tls)
demo/                agentified demo site + two agents
docs/                CHALLENGE_SPEC.md, ARCHITECTURE.md, DEVPOST.md, VIDEO_SCRIPT.md, DORIEN_STEPS.md

## Core contract (packages/core)
generateKeys() -> { ed25519: {publicKey, secretKey}, mldsa65: {publicKey, secretKey} }   (Uint8Array)
signCard(card: object, keys, opts?: {kid, expiresAt}) -> signedCard   // adds "proof": {alg:"hybrid-ed25519-mldsa65", kid, created, expires, sigEd25519, sigMlDsa65} base64url; public keys in card.keys
verifyCard(signedCard, opts?: {now, requireHybrid: true, trustedKids?}) -> { valid: boolean, checks: {name, ok, detail}[], level: "pq-hybrid"|"classical-only"|"invalid" }
canonicalize(obj) -> string   // RFC 8785 JCS
Crypto library: audited/open-source pure JS (e.g. @noble/post-quantum + @noble/curves); verify license is OSI.

## House rules (Dorien)
- No em dashes in UI, README or copy. No emoji or stock icon sets in UI; custom SVG marks only.
- Never write secrets/keys into the repo (demo keys generated at runtime or clearly-labeled test-only).
- Honest claims: every stat sourced (report, org, year). No fabricated metrics.
- License: Apache-2.0 (confirm vs challenge rules).

## Contract notes
- core (Dec 10 2026, backward-compatible additions, details in packages/core/README.md):
  - card.keys = { kid, ed25519, mldsa65, previousKeys? } (public keys base64url; previousKeys newest first, each
    { kid, ed25519, mldsa65, handover: { to, at, sigEd25519, sigMlDsa65 } } signed by the OLD keys).
  - proof.created / proof.expires are ISO 8601 UTC strings. signCard opts also accept createdAt and
    classicalOnly (test/demo only: alg "ed25519", for the "refuse a classical-only peer" demo).
  - kid = base64url(SHA-256("pq-agent-trust/kid/v1" || 0x00 || ed25519Pk || mldsa65Pk)); opts.kid is an assertion.
  - verifyCard also returns kid and accepts clockSkewMs (default 5 min). It never throws. A trustedKids miss
    gives level "invalid"; a classical-only card with requireHybrid gives level "classical-only", valid false.
  - Extra exports: rotateCard, createHandover, computeKid, publicKeysToJson, signingInput, canonicalizeToBytes,
    toBase64url, fromBase64url.
- research (Dec 10 2026, details in docs/CHALLENGE_SPEC.md and docs/ARCHITECTURE.md section 0):
  - Stage One of judging is pass/fail on MVP Profile 0.3 conformance: each demo site must be a full open agentic
    website (agent-manifest.json, resolved .network.json, copied reference runtime, chat UI, BYOK, two-agent network,
    site action, peer loaded from a second origin after consent). Build demo sites with the challenge repo's
    agentify-website skill.
  - PQ Agent Card lives at /.well-known/pq-agent-card.json (plus optional pointer agent-manifest.json pq_trust.card)
    and binds sha256 of agent-manifest.json and each .network.json. Optional manifest block pq_trust {version, card,
    policy, peers}. Refusal = packages/web guardConsent(engine, policy) wrapping the runtime's engine.onConsent.
  - Checker: GET /check?url= -> pq-agent-trust/readiness/v1 JSON (ARCHITECTURE.md 5.1) plus optional POST /mcp tool
    check_pq_readiness.
  - @noble/post-quantum states it is NOT independently audited: do not call it "audited" in copy.
  - Video: under 2 minutes, public YouTube, entrant explaining (no AI-generated narration).
- checker (Dec 10 2026, backward-compatible, details in checker/README.md):
  - Report = ARCHITECTURE.md 5.1 readiness/v1 fields plus summary fields: host, tlsVersion ("TLS 1.3" style),
    pqKeyExchange {supported, group, x25519mlkem768}, classicalFallbackGroup, agentCard {found, url, kind, level,
    verified:false, name, proofAlg}, recommendations[], scoreBreakdown[]. certificate also has sigAlg, keyAlg,
    daysLeft, valid, verifyError. probes[] items may carry error. http also has status.
  - agentCard.level is structural only: "pq-hybrid-claimed" | "classical-only" | "unsigned" | "invalid" | "none"
    (deliberately not "pq-hybrid": the checker never verifies signatures; packages/core verifyCard does).
  - Grade "classical" (not "classical-only"); pq-ready also requires no TLS 1.0/1.1 and no HelloRetryRequest.
    Real hosts: cloudflare.com and www.google.com grade pq-partial (they still accept TLS 1.0/1.1).
  - Extra error codes: 502 dns_failed, 503 busy. 502/504 bodies include the partial report.
  - /mcp serves MCP 2024-11-05..2025-11-25 (initialize flow) and 2026-07-28 (stateless, server/discover); JSON
    responses only, no SSE. CORS default "*" (ALLOWED_ORIGINS to restrict). Cache 10 min per host+port+site folder.
  - Needs Go 1.26+ (SecP256r1MLKEM768, ConnectionState.HelloRetryRequest); Docker uses golang:1.27-alpine.
- web (Dec 10 2026, backward-compatible, details in packages/web/README.md):
  - <pq-agent-badge> accepts src (alias card) as the card URL, as well as origin; with both, the card must be bound
    to origin. Extra attributes: transport ("require-pq"), on-missing ("warn"), theme, label. Reflects state, level
    and decision. state values are exactly ARCHITECTURE 4.1 (loading, verified, classical, refused, missing, error);
    "error" is labelled "Unreachable" in the UI. A classical-only card under require="pq-hybrid" is state "refused"
    with level "classical-only".
  - PeerVerdict.level adds "unreachable" (network error, timeout, HTTP error other than 404/410); "missing" = 404/410.
    Verdict also carries host, cardUrl, name, expires (name/expires only after the signatures verify), pinned,
    checkedAt, policy. Extra check names: fetch, pinning (advisory TOFU note), origin, manifest-url, manifest-sha256,
    manifest-json, network-listed, network-url, network-entry, network-sha256 (with network), transport.
  - Agent API: trustPeer(cardUrl, policy?, extra?) -> Promise<PeerVerdict> (short form of verifyPeer; policy may
    carry kids, networks, checker, host). verifyPeer option names: host | origin | cardUrl, networks, kids, policy,
    checker, now, fetch, timeoutMs, signal. policy.transport "require-pq" | "report" (default).
  - guardConsent(engine, config) returns { verdicts, restore() }; config is { policy, peers, checker, onVerdict } or
    the pq_trust block itself. "always" is also downgraded to "allow" after a warn verdict.
  - Bundles: dist/pq-agent-trust.js (+ .min.js) ESM, dist/pq-agent-badge.min.js classic script with global
    PQAgentTrust. Importing either registers <pq-agent-badge>.
- demo (Dec 10 2026, backward-compatible, details in demo/README.md):
  - build_network.mjs --check (skill at a83e23a) accepts a manifest with the pq_trust block: no error, no warning.
  - Card body may carry "offers": [{ url }] pointing at a signed offer document (type "pq-agent-offer/v1", signed
    by signCard with the card's keys; verify with trustedKids = [card kid]).
  - pq_trust.peers[host] may carry "label" (display name for trace and verdicts).
  - demo/src/verify-peer.js and guard-consent.js are thin adapters over @pq-agent-trust/web (integration, Dec 10
    2026): they keep the demo option names (networkName, pinnedKids, siteBase for manifest pq_trust.card pointer
    discovery, fetchImpl, onStep) and add the trace and trust log. Check names are packages/web's (origin,
    manifest-sha256, network-sha256, ...). The demo bundle resolves packages/web via its "source" export condition
    so packages/core is bundled once.
- review fixes (Dec 10 2026, details in packages/core/README.md and packages/web/README.md):
  - Signed documents carry a string "type" (signCard adds "pq-agent-card/v1" when absent). Signatures are
    domain-separated: Ed25519 signs UTF-8(type) || 0x00 || signingInput, ML-DSA-65 signs signingInput with
    context UTF-8(type). Cards signed before this change no longer verify: rebuild. verifyCard opts add
    expectedType and maxValidityMs (default 90 days); it also returns pinnedVia. New check name "type".
  - Handover entries add a signed notAfter (default at + 30 days, max 90). A pinned old kid only reaches the
    new key before notAfter. Callers should ratchet (replace pinnedVia with kid).
  - packages/web: verifyPeer without kids and without pinStore gives decision "warn" (level pq-hybrid), never
    "allow". New option pinStore (createLocalPinStore / createMemoryPinStore, TOFU with ratchet), badge
    attribute tofu, badge state "unpinned" (added to the ARCHITECTURE 4.1 list). Verdict adds pinSource and
    binding {siteBase, networks}. Duplicate JSON member names and cross-host or non-https redirects refuse.
  - guardConsent also wraps engine.resolveRemote: the runtime may only load the verified card.site.base folder
    and the hash-checked network names of an allowed host; the handle adds bindings.
  - core adds signA2ACard / verifyA2ACard; demo sites publish /.well-known/agent-card.json (EdDSA + ML-DSA-65
    AgentCardSignature entries, same kid) and list both cards in .well-known/nsdeploy.json.
  - demo: Quick Cacao is now re-signed with attacker keys (refused by trusted-kid); cards expire at
    PQAT_CARD_EXPIRES (default 2027-02-01T00:00:00Z); each dist/<site>/ gets a .vercelignore; js/pqat-config.json
    adds pins {host: [kid]}.
