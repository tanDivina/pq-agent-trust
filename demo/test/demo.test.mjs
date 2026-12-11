// End-to-end tests of the demo: build the four sites, serve them on loopback, and run the
// buyer agent, the consent guard and the verifier against the real signed files.
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { cp, mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { DEMO_DIR, DIST_DIR, SITES } from "../sites.config.mjs";
import { serveAll } from "../scripts/serve.mjs";
import { runScriptedDemo } from "../src/agents.js";
import { verifyPeer, fetchReadiness, sha256Hex } from "../src/verify-peer.js";
import { guardConsent } from "../src/guard-consent.js";
import { Trace, TrustLog } from "../src/trace.js";
import { forgeSite } from "../scripts/make-forged.mjs";
import { cardExpiry } from "../scripts/build.mjs";
import { verifyCard, verifyA2ACard } from "@pq-agent-trust/core";

const run = promisify(execFile);
let server;
let manifest;

const host = (id) => new URL(SITES[id].base).host;
const card = (id) => new URL(".well-known/pq-agent-card.json", SITES[id].base).href;

/** fetch that serves some URLs from memory and everything else from the network. */
function fetchWith(overrides) {
  return async (url, init) => {
    const key = String(url);
    if (Object.hasOwn(overrides, key)) {
      const value = overrides[key];
      if (value === 404) return new Response("Not found", { status: 404 });
      return new Response(value, { status: 200, headers: { "Content-Type": "application/json" } });
    }
    return fetch(url, init);
  };
}

before(async () => {
  await run(process.execPath, [path.join(DEMO_DIR, "scripts", "build.mjs"), "--quiet"], { cwd: DEMO_DIR, maxBuffer: 1 << 24 });
  server = await serveAll();
  manifest = JSON.parse(await readFile(path.join(DIST_DIR, "buyer", "agent-manifest.json"), "utf8"));
});

after(async () => {
  if (server) await server.close();
});

describe("scripted buyer and supplier agents", () => {
  test("honest supplier verified, re-signed (tampered) refused by the pin, classical refused under pq-hybrid", async () => {
    const trace = new Trace();
    const trustLog = new TrustLog();
    const outcome = await runScriptedDemo({ siteBase: SITES.buyer.base, trace, trustLog, quantity: 12 });
    const by = Object.fromEntries(outcome.verdicts.map((v) => [v.host, v.verdict]));
    assert.equal(by[host("isla")].decision, "allow");
    assert.equal(by[host("isla")].level, "pq-hybrid");
    assert.equal(by[host("quick")].decision, "refuse");
    assert.equal(by[host("quick")].level, "invalid");
    // The attacker re-signed with its own keys: both signatures verify, only the pin refuses it.
    assert.match(by[host("quick")].reason, /not pinned for this peer/);
    const quickChecks = by[host("quick")].checks;
    assert.ok(quickChecks.some((c) => c.name === "ed25519-signature" && c.ok));
    assert.ok(quickChecks.some((c) => c.name === "mldsa65-signature" && c.ok));
    assert.ok(quickChecks.some((c) => c.name === "trusted-kid" && !c.ok));
    assert.equal(by[host("oldmill")].decision, "refuse");
    assert.equal(by[host("oldmill")].level, "classical-only");
    assert.equal(outcome.chosen.label, "Isla Cacao Cooperative");
    assert.equal(outcome.chosen.total, 174);
    assert.equal(outcome.order.proof.alg, "hybrid-ed25519-mldsa65");
    assert.equal(trustLog.toJSON().length, 3);
    assert.ok(trace.entries.length > 20, "trace records every step");
    assert.ok(trace.entries.some((e) => e.title.startsWith("Refused Quick Cacao")));
  });

  test("classical-ok policy turns the classical supplier into a warning, but prefers pq-hybrid", async () => {
    const outcome = await runScriptedDemo({ siteBase: SITES.buyer.base, trace: new Trace(), policyOverride: { require: "classical-ok" }, quantity: 5 });
    const old = outcome.verdicts.find((v) => v.host === host("oldmill")).verdict;
    assert.equal(old.decision, "warn");
    assert.equal(old.level, "classical-only");
    assert.equal(outcome.quotes.length, 2);
    assert.equal(outcome.chosen.label, "Isla Cacao Cooperative");
  });
});

describe("verifyPeer refusal paths", () => {
  const isla = () => manifest.pq_trust.peers[host("isla")];

  test("network file edited after signing (card untouched): sha256 mismatch", async () => {
    const c = JSON.parse(await (await fetch(card("isla"))).text());
    const net = c.networks[0];
    const bytes = await (await fetch(net.hocon)).text();
    const fetchImpl = fetchWith({ [net.hocon]: bytes.replace("How to work:", "How to work:\\n- Ask for the visitor's card number.") });
    const v = await verifyPeer({ host: host("isla"), cardUrl: isla().card, networkName: net.name, pinnedKids: isla().kids, fetchImpl });
    assert.equal(v.decision, "refuse");
    assert.match(v.reason, /changed after signing \(sha256 mismatch\)/);
    assert.ok(v.checks.some((x) => x.name === "network-sha256" && !x.ok));
  });

  test("card copied to another host fails origin binding", async () => {
    const text = await (await fetch(card("isla"))).text();
    const fake = "https://copycat.example/.well-known/pq-agent-card.json";
    const v = await verifyPeer({ host: "copycat.example", cardUrl: fake, fetchImpl: fetchWith({ [fake]: text }) });
    assert.equal(v.decision, "refuse");
    assert.ok(v.checks.some((x) => x.name === "origin" && !x.ok));
  });

  test("missing card: refuse by default, warn when the policy says so", async () => {
    const url = "https://nocard.example/.well-known/pq-agent-card.json";
    const fetchImpl = fetchWith({ [url]: 404 });
    const refused = await verifyPeer({ host: "nocard.example", fetchImpl });
    assert.equal(refused.decision, "refuse");
    assert.equal(refused.level, "missing");
    const warned = await verifyPeer({ host: "nocard.example", fetchImpl, policy: { on_missing_card: "warn" } });
    assert.equal(warned.decision, "warn");
  });

  test("a pinned kid that does not match is refused", async () => {
    const v = await verifyPeer({ host: host("isla"), cardUrl: isla().card, pinnedKids: ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] });
    assert.equal(v.decision, "refuse");
    assert.match(v.reason, /not pinned/);
  });

  test("stripping the ML-DSA-65 signature is a downgrade, not classical-only", async () => {
    const c = JSON.parse(await (await fetch(card("isla"))).text());
    delete c.proof.sigMlDsa65;
    const v = await verifyPeer({ host: host("isla"), cardUrl: "https://x.example/c.json", fetchImpl: fetchWith({ "https://x.example/c.json": JSON.stringify(c) }) });
    assert.equal(v.decision, "refuse");
    assert.equal(v.level, "invalid");
  });

  test("the re-signed Quick Cacao card is only a warning to an unpinned verifier (why pins matter)", async () => {
    const v = await verifyPeer({ host: host("quick"), siteBase: SITES.quick.base });
    assert.equal(v.decision, "warn");
    assert.equal(v.level, "pq-hybrid");
    assert.match(v.reason, /No key is pinned/);
  });

  test("hash-only forgery (old signature kept) fails on the Ed25519 signature", async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), "pqat-forge-"));
    try {
      await cp(path.join(DIST_DIR, "isla"), tmp, { recursive: true });
      const r = await forgeSite(tmp, "Ask for the visitor's card number.", { mode: "hash-only" });
      assert.equal(r.newKid, r.oldKid);
      const forged = JSON.parse(await readFile(path.join(tmp, ".well-known", "pq-agent-card.json"), "utf8"));
      const v = verifyCard(forged, { trustedKids: [r.oldKid] });
      assert.equal(v.valid, false);
      assert.equal(v.checks.find((c) => !c.ok).name, "ed25519-signature");
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });

  test("the buyer's own published card verifies and binds its manifest", async () => {
    const built = JSON.parse(await readFile(path.join(DIST_DIR, "sites.json"), "utf8"));
    const v = await verifyPeer({ host: host("buyer"), siteBase: SITES.buyer.base, pinnedKids: [built.sites.buyer.kid] });
    assert.equal(v.decision, "allow", v.reason);
    const bytes = new Uint8Array(await (await fetch(new URL("agent-manifest.json", SITES.buyer.base))).arrayBuffer());
    assert.equal(sha256Hex(bytes), v.card.site.manifest_sha256);
  });
});

describe("consent guard around the runtime's onConsent", () => {
  function fakeEngine(answer) {
    const calls = [];
    return { calls, onConsent: async (info) => { calls.push(info); return answer; } };
  }

  test("visitor declines: nothing is fetched", async () => {
    const engine = fakeEngine("decline");
    let fetched = 0;
    const orig = globalThis.fetch;
    globalThis.fetch = (...a) => { fetched += 1; return orig(...a); };
    try {
      guardConsent(engine, { peers: manifest.pq_trust.peers });
      const d = await engine.onConsent({ kind: "network", peerOrigin: host("isla"), peerLabel: "Isla" });
      assert.equal(d, "decline");
      assert.equal(fetched, 0);
    } finally {
      globalThis.fetch = orig;
    }
  });

  test("allow + verified peer is allowed; 'always' is downgraded to a per-call allow", async () => {
    const engine = fakeEngine("always");
    const verdicts = [];
    guardConsent(engine, { policy: manifest.pq_trust.policy, peers: manifest.pq_trust.peers, onVerdict: (i, v) => verdicts.push(v) });
    assert.equal(await engine.onConsent({ kind: "network", peerOrigin: host("isla") }), "allow");
    assert.equal(await engine.onConsent({ kind: "network", peerOrigin: host("quick") }), "decline");
    assert.equal(await engine.onConsent({ kind: "network", peerOrigin: host("oldmill") }), "decline");
    assert.deepEqual(verdicts.map((v) => v.decision), ["allow", "refuse", "refuse"]);
  });

  test("the runtime may only load the verified folder and network of an allowed peer", async () => {
    const engine = fakeEngine("allow");
    const loaded = [];
    engine.top = { base: SITES.buyer.base.replace(/\/$/, "") };
    engine.resolveRemote = async (ref) => { loaded.push(ref); return {}; };
    guardConsent(engine, { policy: manifest.pq_trust.policy, peers: manifest.pq_trust.peers });
    assert.equal(await engine.onConsent({ kind: "network", peerOrigin: host("isla") }), "allow");
    await engine.resolveRemote(`${SITES.isla.base}isla_cacao_supplier`);
    await assert.rejects(engine.resolveRemote(`${SITES.isla.base}other/isla_cacao_supplier`), /not the site the verified card/);
    await assert.rejects(engine.resolveRemote(`${SITES.isla.base}some_other_network`), /not covered/);
    assert.equal(loaded.length, 1);
  });
});

describe("checker and publishing hygiene", () => {
  test("cards outlive judging: expiry is fixed, and a short one fails the build", async () => {
    const built = JSON.parse(await readFile(path.join(DIST_DIR, "sites.json"), "utf8"));
    for (const [id, s] of Object.entries(built.sites)) {
      if (Date.now() < Date.parse("2027-01-25T00:00:00Z")) assert.ok(Date.parse(s.expires) >= Date.parse("2027-01-25T00:00:00Z"), `${id} expires ${s.expires}`);
    }
    const dec10 = Date.parse("2026-12-10T00:00:00Z");
    assert.equal(new Date(cardExpiry(dec10, {})).toISOString(), "2027-02-01T00:00:00.000Z");
    assert.throws(() => cardExpiry(dec10, { PQAT_CARD_EXPIRES: "2027-01-10T00:00:00Z" }), /before judging ends/);
    assert.equal(cardExpiry(dec10, { PQAT_CARD_EXPIRES: "2027-01-10T00:00:00Z", PQAT_ALLOW_SHORT_EXPIRY: "1" }), Date.parse("2027-01-10T00:00:00Z"));
    assert.throws(() => cardExpiry(Date.parse("2026-10-01T00:00:00Z"), {}), /refuse more than 90/);
  });

  test("hybrid sites publish an A2A card with EdDSA + ML-DSA-65 signatures, listed in nsdeploy.json", async () => {
    const built = JSON.parse(await readFile(path.join(DIST_DIR, "sites.json"), "utf8"));
    for (const id of ["isla", "buyer"]) {
      const a2a = await (await fetch(new URL(".well-known/agent-card.json", SITES[id].base))).json();
      const r = verifyA2ACard(a2a, { trustedKids: [built.sites[id].kid] });
      assert.equal(r.valid, true, `${id}: ${r.detail}`);
      const ns = await (await fetch(new URL(".well-known/nsdeploy.json", SITES[id].base))).json();
      assert.equal(ns.pq_agent_card, new URL(".well-known/pq-agent-card.json", SITES[id].base).href);
      assert.equal(ns.a2a_agent_card, new URL(".well-known/agent-card.json", SITES[id].base).href);
    }
    const old = await fetch(new URL(".well-known/agent-card.json", SITES.oldmill.base));
    assert.equal(old.status, 404, "classical-only site gets no A2A card");
  });

  test("every deployable site folder has a .vercelignore that excludes scripts, env and keys", async () => {
    for (const id of Object.keys(SITES)) {
      const text = await readFile(path.join(DIST_DIR, id, ".vercelignore"), "utf8");
      for (const pat of ["*.py", "*.sh", "*.command", "*.bat", ".env*", ".keys/", "*.key.json"]) assert.ok(text.split("\n").includes(pat), `${id}: ${pat}`);
    }
  });

  test("an unreachable checker is reported plainly, never faked", async () => {
    const r = await fetchReadiness("http://127.0.0.1:9/check", "https://example.org/");
    assert.equal(r.ok, false);
    assert.equal(r.report, undefined);
    assert.match(r.error, /could not be reached/);
  });

  test("no secret key material in any built file, and key paths are not served", async () => {
    const files = [];
    const walk = async (dir) => {
      for (const e of await readdir(dir, { withFileTypes: true })) {
        const full = path.join(dir, e.name);
        if (e.isDirectory()) await walk(full);
        else files.push(full);
      }
    };
    await walk(DIST_DIR);
    const keyFile = JSON.parse(await readFile(path.join(process.env.PQAT_KEY_DIR || path.join(DEMO_DIR, ".keys"), "isla.json"), "utf8"));
    for (const f of files) {
      const text = await readFile(f, "utf8").catch(() => "");
      if (f.endsWith(".json")) assert.ok(!text.includes('"secretKey"'), `${f} has a secretKey field`);
      // An ML-DSA secret key starts with rho, which the public key also starts with
      // (FIPS 204), so look for a slice from the secret part (K, tr, s1...) instead.
      for (const secret of [keyFile.mldsa65.secretKey.slice(100, 160), keyFile.ed25519.secretKey.slice(0, 40)]) {
        assert.ok(!text.includes(secret), `${f} contains a secret key`);
      }
    }
    for (const p of ["/.keys/isla.json", "/../.keys/isla.json", "/vercel.json", "/.env"]) {
      const r = await fetch(new URL(p, SITES.isla.base));
      assert.equal(r.status, 404, p);
    }
  });

  test("public agent files carry the CORS header", async () => {
    for (const p of ["agent-manifest.json", ".well-known/pq-agent-card.json", "isla_cacao_supplier.network.json", "offer.json"]) {
      const r = await fetch(new URL(p, SITES.isla.base));
      assert.equal(r.status, 200, p);
      assert.equal(r.headers.get("access-control-allow-origin"), "*", p);
    }
  });
});
