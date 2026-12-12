// Where each demo site is served. Local defaults use two host names (localhost and
// 127.0.0.1) and one port per site, so every supplier is a separate origin, as the
// open agentic web spec requires for a peer. Override with env vars for a real deploy,
// for example PQAT_BASE_ISLA=https://isla-cacao.example/ (keep the trailing slash).
import path from "node:path";
import { fileURLToPath } from "node:url";

export const DEMO_DIR = path.dirname(fileURLToPath(import.meta.url));
export const DIST_DIR = path.join(DEMO_DIR, "dist");

/** Secret keys live here. Gitignored, never inside dist/. Override with PQAT_KEY_DIR. */
export const KEY_DIR = process.env.PQAT_KEY_DIR || path.join(DEMO_DIR, ".keys");

/** The PQ readiness checker (checker/ in this repo). GET <CHECKER_URL>?url=... */
export const CHECKER_URL = checkerUrl(process.env.PQAT_CHECKER || "http://localhost:8090/check");

/** Accept the checker's bare origin too: https://checker.example becomes https://checker.example/check. */
export function checkerUrl(value) {
  const url = new URL(value);
  if (url.pathname === "/" || url.pathname === "") url.pathname = "/check";
  return url.href;
}

function base(envName, fallback) {
  const value = process.env[envName] || fallback;
  return value.endsWith("/") ? value : `${value}/`;
}

/**
 * The buyer site plus three supplier sites. Each supplier is built from sites/supplier
 * with its own data. "trust" says how its card is made:
 *   hybrid      Ed25519 + ML-DSA-65 card, files unchanged after signing (honest)
 *   tampered    hybrid card, then the network file AND the card were edited after signing
 *   classical   Ed25519-only card (signCard classicalOnly, demo only)
 */
export const SITES = {
  buyer: { id: "buyer", base: base("PQAT_BASE_BUYER", "http://localhost:8080/"), port: 8080 },
  isla: { id: "isla", base: base("PQAT_BASE_ISLA", "http://127.0.0.1:8081/"), port: 8081, trust: "hybrid" },
  quick: { id: "quick", base: base("PQAT_BASE_QUICK", "http://127.0.0.1:8082/"), port: 8082, trust: "tampered" },
  oldmill: { id: "oldmill", base: base("PQAT_BASE_OLDMILL", "http://127.0.0.1:8083/"), port: 8083, trust: "classical" },
};

/** The local base URLs written in the source files; the build swaps them for SITES[*].base. */
export const SOURCE_BASES = {
  buyer: "http://localhost:8080/",
  isla: "http://127.0.0.1:8081/",
  quick: "http://127.0.0.1:8082/",
  oldmill: "http://127.0.0.1:8083/",
};
