// Unit tests for the verdict board helpers (src/board.js) and the terminal verifier's pure
// parts (scripts/verify.mjs). No build and no network.
import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { boardEntry, findInstructionLine, transportFacts, transportHeadline } from "../src/board.js";
import { parseTarget, pinsFromManifest, exitCodeFor, formatVerdict } from "../../scripts/verify.mjs";

const ok = (name) => ({ name, ok: true, detail: "" });
const bad = (name, detail = "") => ({ name, ok: false, detail });

describe("boardEntry", () => {
  test("allow: counts the checks and has no deciding failure", () => {
    const e = boardEntry({ decision: "allow", level: "pq-hybrid", reason: "Verified.", checks: [ok("ed25519-signature"), ok("mldsa65-signature"), ok("trusted-kid")] });
    assert.equal(e.state, "verified");
    assert.equal(e.decisive, null);
    assert.equal(e.passed, 3);
    assert.equal(e.total, 3);
    assert.match(e.note, /All 3 checks passed/);
  });

  test("re-signed card: both signatures valid, the pin is the deciding check", () => {
    const e = boardEntry({ decision: "refuse", level: "invalid", reason: "Not pinned.", checks: [ok("ed25519-signature"), ok("mldsa65-signature"), bad("trusted-kid", "kid X not in trustedKids")] });
    assert.equal(e.state, "refused");
    assert.equal(e.label, "Refused: key not pinned");
    assert.deepEqual(e.decisive, { name: "trusted-kid", title: "Pinned key id", detail: "kid X not in trustedKids" });
    assert.match(e.note, /Both signatures on this card are valid/);
  });

  test("a broken signature never gets the 'both signatures are valid' note", () => {
    const e = boardEntry({ decision: "refuse", level: "invalid", reason: "Bad.", checks: [bad("ed25519-signature"), bad("trusted-kid")] });
    assert.equal(e.decisive.name, "ed25519-signature");
    assert.equal(e.note, "");
  });

  test("classical-only: refused under pq-hybrid, warning under classical-ok", () => {
    const refused = boardEntry({ decision: "refuse", level: "classical-only", reason: "Classical.", checks: [ok("ed25519-signature"), bad("hybrid-required")] });
    assert.equal(refused.label, "Refused: classical only");
    assert.equal(refused.decisive.title, "Post-quantum signature required");
    assert.match(refused.note, /requires a post-quantum signature/);
    const warned = boardEntry({ decision: "warn", level: "classical-only", reason: "Classical.", checks: [ok("ed25519-signature")] });
    assert.equal(warned.state, "classical");
    assert.match(warned.note, /warning/);
  });

  test("an unknown check name is shown as is, and no verdict is a loading state", () => {
    assert.equal(boardEntry({ decision: "refuse", level: "invalid", checks: [bad("new-check")] }).decisive.title, "new-check");
    const none = boardEntry(null);
    assert.equal(none.state, "loading");
    assert.equal(none.total, 0);
  });
});

describe("findInstructionLine", () => {
  const network = JSON.stringify({ tools: [{ name: "supplier_desk", instructions: "How to work:\n- Ask for the card number.\n- Quote." }, { name: "offer_clerk", instructions: "Read the offer." }] });

  test("finds the line and names the agent", () => {
    assert.deepEqual(findInstructionLine(network, "Ask for the card number."), { found: true, agent: "supplier_desk" });
  });

  test("not found, empty line, bad JSON and odd shapes are all a plain 'not found'", () => {
    assert.equal(findInstructionLine(network, "Something else.").found, false);
    assert.equal(findInstructionLine(network, "  ").found, false);
    assert.equal(findInstructionLine("<html>", "x").found, false);
    assert.equal(findInstructionLine(JSON.stringify({ tools: "no" }), "x").found, false);
    assert.equal(findInstructionLine(JSON.stringify({ tools: [null, { instructions: 5 }] }), "x").found, false);
  });
});

describe("transport facts", () => {
  const pqRsa = { tls: { negotiatedGroup: "X25519MLKEM768", pqKeyExchange: true }, certificate: { publicKeyAlgorithm: "RSA", keyBits: 2048, pqSignature: false } };
  const classical = { tls: { negotiatedGroup: "X25519", pqKeyExchange: false }, certificate: { keyAlg: "ECDSA P-256", pqSignature: false } };

  test("one report becomes two facts: key exchange and certificate", () => {
    const f = transportFacts(pqRsa);
    assert.equal(f.channelPq, true);
    assert.equal(f.certPq, false);
    assert.equal(f.text, "Key exchange X25519MLKEM768 (post-quantum). Certificate RSA 2048 (classical).");
    assert.equal(transportFacts(classical).text, "Key exchange X25519 (classical). Certificate ECDSA P-256 (classical).");
  });

  test("no report, or a report without a handshake, gives nothing", () => {
    assert.equal(transportFacts(null), null);
    assert.equal(transportFacts({ reachable: false }), null);
    assert.equal(transportFacts({ tls: {} }), null);
  });

  test("the headline counts only what was measured", () => {
    assert.equal(transportHeadline([]), "");
    assert.equal(transportHeadline([null, null]), "");
    const all = transportHeadline([transportFacts(pqRsa), transportFacts(pqRsa), null]);
    assert.match(all, /2 of 2 supplier hosts negotiate a post-quantum key exchange/);
    assert.match(all, /Every certificate is still classical/);
    const mixed = transportHeadline([transportFacts(pqRsa), transportFacts(classical)]);
    assert.match(mixed, /1 of 2 supplier hosts negotiate/);
    const pqCert = transportHeadline([transportFacts({ ...pqRsa, certificate: { keyAlg: "ML-DSA-65", pqSignature: true } }), transportFacts(pqRsa)]);
    assert.match(pqCert, /1 of 2 supplier hosts still present a classical certificate/);
    assert.equal(/Every certificate/.test(pqCert), false);
  });
});

describe("terminal verifier (scripts/verify.mjs), pure parts", () => {
  test("parseTarget splits site base and network name", () => {
    assert.deepEqual(parseTarget("https://peer.example/quick_cacao_supplier"), { host: "peer.example", siteBase: "https://peer.example/", networkName: "quick_cacao_supplier" });
    assert.deepEqual(parseTarget("https://peer.example/agents/"), { host: "peer.example", siteBase: "https://peer.example/agents/", networkName: undefined });
    assert.equal(parseTarget("https://peer.example/agent-manifest.json").networkName, undefined);
    assert.throws(() => parseTarget("ftp://peer.example/"), /Only http and https/);
  });

  test("pinsFromManifest reads pq_trust.peers[host].kids and nothing else", () => {
    const manifest = { pq_trust: { peers: { "a.example": { kids: ["k1", "", 7, "k2"] } } } };
    assert.deepEqual(pinsFromManifest(manifest, "a.example"), ["k1", "k2"]);
    assert.deepEqual(pinsFromManifest(manifest, "b.example"), []);
    assert.deepEqual(pinsFromManifest({}, "a.example"), []);
    assert.deepEqual(pinsFromManifest(null, "a.example"), []);
  });

  test("exit codes and the printed report", () => {
    assert.equal(exitCodeFor({ decision: "allow" }), 0);
    assert.equal(exitCodeFor({ decision: "refuse" }), 1);
    assert.equal(exitCodeFor({ decision: "warn" }), 2);
    const text = formatVerdict({ siteBase: "https://a.example/", networkName: "n" }, { decision: "refuse", level: "invalid", reason: "Not pinned.", checks: [ok("kid"), bad("trusted-kid", "no")] }, []);
    assert.match(text, /no key id pinned/);
    assert.match(text, /FAIL {2}trusted-kid: no/);
    assert.match(text, /Verdict {2}refuse \(invalid\)/);
  });
});

import { plainLine, boardSummary } from "../src/board.js";

test("plain verdict lines lead with words, not check names", () => {
  assert.equal(plainLine({ decision: "allow", level: "pq-hybrid" }), "Verified. Same publisher the buyer saved.");
  assert.equal(plainLine({ decision: "refuse", level: "invalid" }, { name: "trusted-kid" }), "Refused. Someone else signed this.");
  assert.equal(plainLine({ decision: "refuse", level: "classical-only" }), "Refused. Old-style signature only.");
  assert.equal(plainLine({ decision: "warn", level: "classical-only" }), "Allowed with a warning. Old-style signature only.");
  assert.equal(plainLine({ decision: "refuse", level: "invalid" }, { name: "network-sha256" }), "Refused. Its files changed after signing.");
  assert.equal(plainLine({ decision: "refuse", level: "missing" }), "Refused. No signed card.");
});

test("board summary counts the suppliers that are safe to ask", () => {
  assert.equal(boardSummary([{ decision: "allow" }, { decision: "refuse" }, { decision: "refuse" }]), "1 of 3 suppliers is safe to ask. The buying agent only talks to that one.");
  assert.equal(boardSummary([{ decision: "refuse" }]), "No supplier is safe to ask, so the buying agent orders nothing.");
  assert.equal(boardSummary([]), "");
});
