// Pure helpers for the home page's verdict board: three suppliers side by side, each with
// its verdict and the one check that decided it. No DOM here, so the logic is unit tested.
//
// Everything on the board comes from a live verdict (packages/web verifyPeer) or a live
// readiness report (checker/). The only fixed text is the "setup" line per supplier, which
// the build writes into js/pqat-config.json and which says what was done to that demo site.

import { verdictState } from "./ui.js";

/** Plain names for the checks a visitor is most likely to see decide a verdict. */
const CHECK_WORDS = {
  "trusted-kid": "Pinned key id",
  "hybrid-required": "Post-quantum signature required",
  "ed25519-signature": "Ed25519 signature",
  "mldsa65-signature": "ML-DSA-65 signature",
  "network-sha256": "Network file hash",
  "manifest-sha256": "Manifest hash",
  origin: "Card names this host",
  expires: "Expiry",
  fetch: "Card fetch",
};

function passed(checks, name) {
  return checks.some((c) => c.name === name && c.ok);
}

/** One short sentence a non-specialist can read first. The check names come second. */
export function plainLine(verdict, failed = null) {
  if (!verdict) return "";
  const { decision, level } = verdict;
  if (decision === "allow") return "Verified. Same publisher the buyer saved.";
  if (level === "missing") return decision === "warn" ? "Allowed with a warning. No signed card." : "Refused. No signed card.";
  if (level === "classical-only") return decision === "warn" ? "Allowed with a warning. Old-style signature only." : "Refused. Old-style signature only.";
  if (level === "unreachable") return "Refused. The site could not be reached.";
  const name = failed && failed.name;
  if (name === "trusted-kid") return "Refused. Someone else signed this.";
  if (name === "manifest-sha256" || name === "network-sha256") return "Refused. Its files changed after signing.";
  if (name === "expires") return "Refused. The card has expired.";
  return decision === "refuse" ? "Refused. The card did not check out." : "Allowed with a warning.";
}

/**
 * One line above the board after a run.
 * @param {{decision: string}[]} verdicts
 */
export function boardSummary(verdicts) {
  const list = Array.isArray(verdicts) ? verdicts : [];
  if (!list.length) return "";
  const safe = list.filter((v) => v && v.decision === "allow").length;
  const n = list.length;
  if (safe === n) return `All ${n} suppliers are safe to ask.`;
  if (safe === 0) return "No supplier is safe to ask, so the buying agent orders nothing.";
  return `${safe} of ${n} suppliers ${safe === 1 ? "is" : "are"} safe to ask. The buying agent only talks to ${safe === 1 ? "that one" : "those"}.`;
}

/**
 * Turn one verdict into what a board column shows.
 *
 * @param {{decision: string, level: string, reason?: string, checks?: {name: string, ok: boolean, detail?: string}[]}} verdict
 * @returns {{state: string, mark: string, label: string, reason: string, passed: number, total: number,
 *   decisive: {name: string, title: string, detail: string}|null, note: string}}
 */
export function boardEntry(verdict) {
  const s = verdictState(verdict);
  const checks = (verdict && verdict.checks) || [];
  const failed = checks.find((c) => !c.ok) || null;
  const entry = {
    state: s.state,
    mark: s.mark,
    label: s.label,
    reason: (verdict && verdict.reason) || "",
    passed: checks.filter((c) => c.ok).length,
    total: checks.length,
    decisive: failed ? { name: failed.name, title: CHECK_WORDS[failed.name] || failed.name, detail: failed.detail || "" } : null,
    note: "",
    plain: "",
  };
  if (!verdict) return entry;
  entry.plain = plainLine(verdict, failed);
  const bothSignaturesValid = passed(checks, "ed25519-signature") && passed(checks, "mldsa65-signature");
  if (failed && failed.name === "trusted-kid" && bothSignaturesValid) {
    entry.note = "Both signatures on this card are valid. It is refused only because the key is not the one this buyer pinned for the host.";
  } else if (verdict.decision === "refuse" && verdict.level === "classical-only") {
    entry.note = "The Ed25519 signature is valid. It is refused because this buyer requires a post-quantum signature as well.";
  } else if (verdict.decision === "warn" && verdict.level === "classical-only") {
    entry.note = "Allowed with a warning under the classical-ok policy. A verified post-quantum supplier is still preferred.";
  } else if (verdict.decision === "allow") {
    entry.note = `All ${entry.total} checks passed, including both signatures, the pinned key id and the file hashes.`;
  }
  return entry;
}

/**
 * Look for an instruction line in a resolved network file (text of a .network.json).
 * Used to show the line planted in the tampered supplier, straight from the file the host
 * serves, instead of asking the visitor to take our word for it.
 *
 * @returns {{found: boolean, agent: string|null}}
 */
export function findInstructionLine(networkText, line) {
  const wanted = String(line || "").trim();
  if (!wanted) return { found: false, agent: null };
  let network;
  try {
    network = JSON.parse(networkText);
  } catch {
    return { found: false, agent: null };
  }
  for (const tool of Array.isArray(network && network.tools) ? network.tools : []) {
    if (tool && typeof tool.instructions === "string" && tool.instructions.includes(wanted)) {
      return { found: true, agent: typeof tool.name === "string" ? tool.name : null };
    }
  }
  return { found: false, agent: null };
}

/**
 * One readiness report (pq-agent-trust/readiness/v1) as two facts: is the key exchange
 * post-quantum, and is the certificate.
 *
 * @returns {{group: string, channelPq: boolean, certificate: string, certPq: boolean, text: string}|null}
 */
export function transportFacts(report) {
  if (!report || !report.tls || !report.tls.negotiatedGroup) return null;
  const cert = report.certificate || {};
  const certName = [cert.publicKeyAlgorithm || cert.keyAlg || "", cert.keyBits || ""].join(" ").trim() || "unknown";
  const channelPq = report.tls.pqKeyExchange === true;
  const certPq = cert.pqSignature === true;
  return {
    group: report.tls.negotiatedGroup,
    channelPq,
    certificate: certName,
    certPq,
    text: `Key exchange ${report.tls.negotiatedGroup} (${channelPq ? "post-quantum" : "classical"}). Certificate ${certName} (${certPq ? "post-quantum" : "classical"}).`,
  };
}

/**
 * One sentence over all the transport facts gathered, or "" when there are none.
 * Counts only what was measured; never fills in a missing report.
 */
export function transportHeadline(facts) {
  const seen = (facts || []).filter(Boolean);
  if (!seen.length) return "";
  const pq = seen.filter((f) => f.channelPq).length;
  const classicalCerts = seen.filter((f) => !f.certPq).length;
  const hosts = (n) => `${n} of ${seen.length} supplier host${seen.length === 1 ? "" : "s"}`;
  const first = `Checked just now: ${hosts(pq)} negotiate a post-quantum key exchange.`;
  const second = classicalCerts === seen.length
    ? " Every certificate is still classical, so TLS alone cannot prove who published an agent once those signatures can be forged. The signed card covers that part."
    : ` ${hosts(classicalCerts)} still present a classical certificate.`;
  return first + second;
}
