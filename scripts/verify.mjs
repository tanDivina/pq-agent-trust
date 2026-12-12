#!/usr/bin/env node
// Verify one agent site's PQ Agent Card from a terminal, with the same verifier the demo
// pages run in the browser (packages/web verifyPeer on packages/core).
//
//   npm run verify -- <site or network URL> [--pins <caller agent-manifest.json URL>]
//                     [--kid <pinned key id>] [--policy pq-hybrid|classical-ok]
//
// --pins reads the pinned key ids for the target host from a caller's manifest
// (pq_trust.peers[host].kids), the way the demo buyer pins its suppliers. Without a pin, a
// valid card is only a warning: anyone who can serve files on a host can sign a fresh card.
//
// Exit code: 0 allow, 1 refuse, 2 warn, 64 bad usage.

import { pathToFileURL } from "node:url";
import { verifyPeer } from "../demo/src/verify-peer.js";

/** Split a site or network URL into the site base and, when present, the network name. */
export function parseTarget(raw) {
  const url = new URL(raw);
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("Only http and https URLs can be checked.");
  let pathname = url.pathname;
  let networkName;
  if (!pathname.endsWith("/")) {
    const last = pathname.slice(pathname.lastIndexOf("/") + 1);
    pathname = pathname.slice(0, pathname.lastIndexOf("/") + 1);
    if (last && !last.includes(".")) networkName = decodeURIComponent(last);
  }
  return { host: url.host, siteBase: `${url.origin}${pathname}`, networkName };
}

/** The key ids a caller's manifest pins for a host, or [] when it pins none. */
export function pinsFromManifest(manifest, host) {
  const entry = manifest && manifest.pq_trust && manifest.pq_trust.peers ? manifest.pq_trust.peers[host] : null;
  return entry && Array.isArray(entry.kids) ? entry.kids.filter((k) => typeof k === "string" && k) : [];
}

export function exitCodeFor(verdict) {
  return verdict.decision === "allow" ? 0 : verdict.decision === "warn" ? 2 : 1;
}

/** The report as plain lines: one per check, then the verdict. */
export function formatVerdict(target, verdict, pins) {
  const lines = [`Target   ${target.siteBase}${target.networkName ? ` (network ${target.networkName})` : ""}`];
  lines.push(pins.length ? `Pinned   ${pins.join(", ")}` : "Pinned   no key id pinned for this host");
  for (const check of verdict.checks || []) {
    lines.push(`  ${check.ok ? "pass" : "FAIL"}  ${check.name}${check.detail ? `: ${check.detail}` : ""}`);
  }
  lines.push(`Verdict  ${verdict.decision} (${verdict.level})`);
  if (verdict.reason) lines.push(`Reason   ${verdict.reason}`);
  return lines.join("\n");
}

export async function run(argv, { fetchImpl = globalThis.fetch } = {}) {
  const flag = (name) => {
    const i = argv.indexOf(`--${name}`);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const valueFlags = new Set(["--pins", "--kid", "--policy"]);
  const positional = argv.filter((a, i) => !a.startsWith("--") && !valueFlags.has(argv[i - 1]));
  if (positional.length !== 1) {
    return { code: 64, text: "Usage: npm run verify -- <site or network URL> [--pins <agent-manifest.json URL>] [--kid <key id>] [--policy pq-hybrid|classical-ok]" };
  }
  const target = parseTarget(positional[0]);
  const pins = [];
  if (flag("kid")) pins.push(flag("kid"));
  if (flag("pins")) {
    const response = await fetchImpl(flag("pins"));
    if (!response.ok) return { code: 64, text: `Could not read pins from ${flag("pins")} (HTTP ${response.status}).` };
    pins.push(...pinsFromManifest(await response.json(), target.host));
  }
  const verdict = await verifyPeer({
    host: target.host,
    siteBase: target.siteBase,
    networkName: target.networkName,
    pinnedKids: pins,
    policy: { require: flag("policy") || "pq-hybrid", on_missing_card: "refuse" },
    fetchImpl,
  });
  return { code: exitCodeFor(verdict), text: formatVerdict(target, verdict, pins), verdict };
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  run(process.argv.slice(2)).then(
    ({ code, text }) => {
      console.log(text);
      process.exit(code);
    },
    (error) => {
      console.error(error.message);
      process.exit(64);
    },
  );
}
