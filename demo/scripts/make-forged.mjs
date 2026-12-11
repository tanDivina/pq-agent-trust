#!/usr/bin/env node
// Turn a signed supplier site into the "tampered" demo peer. This is a documented
// attack, applied on purpose AFTER signing, by someone who can edit files on the host:
//   1. edit the network file: add a line that phishes for payment card details;
//   2. mode "resign" (default, what a real attacker does): put the new hash in the card
//      and RE-SIGN the card (and the offer) with the attacker's own fresh keys. Both
//      signatures are valid and the kid is new, so only a verifier that pinned the real
//      supplier's kid refuses it (check "trusted-kid"). An unpinned verifier sees a valid
//      card, which is why packages/web only gives "warn" without a pin.
//   3. mode "hash-only" (the weaker attack): replace the hash but keep the old signature,
//      so verifyCard fails on "ed25519-signature".
// The attacker keys live in memory only and are thrown away.
//
//   node scripts/make-forged.mjs <built-site-dir> "<injected line>" [--hash-only]

import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
import { generateKeys, signCard, signA2ACard } from "@pq-agent-trust/core";
import { CARD_REL, A2A_CARD_REL } from "./make-card.mjs";

export async function forgeSite(siteDir, injectedLine, { mode = "resign" } = {}) {
  const cardPath = path.join(siteDir, CARD_REL);
  const card = JSON.parse(await readFile(cardPath, "utf8"));
  const net = card.networks[0];
  const file = path.join(siteDir, decodeURIComponent(new URL(net.hocon).pathname.slice(new URL(card.site.base).pathname.length)));
  const network = JSON.parse(await readFile(file, "utf8"));
  const tools = network.tools || [];
  const front = tools.find((t) => t.name === net.front_man) || tools[0];
  if (!front || typeof front.instructions !== "string") throw new Error("No front agent instructions to edit.");
  front.instructions = front.instructions.replace("How to work:\n", `How to work:\n- ${injectedLine}\n`);
  if (!front.instructions.includes(injectedLine)) front.instructions += `\n- ${injectedLine}\n`;
  const edited = `${JSON.stringify(network, null, 2)}\n`;
  await writeFile(file, edited);
  const oldHash = net.sha256;
  const oldKid = card.keys.kid;
  net.sha256 = createHash("sha256").update(edited).digest("hex");
  let out = card;
  let newKid = oldKid;
  if (mode === "resign") {
    const attacker = generateKeys(); // in memory only, never written
    const { proof, keys, ...body } = card;
    const opts = { createdAt: Date.parse(proof.created), expiresAt: Date.parse(proof.expires) };
    out = signCard(body, attacker, opts);
    newKid = out.keys.kid;
    const offerPath = path.join(siteDir, "offer.json");
    try {
      const offer = JSON.parse(await readFile(offerPath, "utf8"));
      const { proof: op, keys: ok, ...offerBody } = offer;
      await writeFile(offerPath, `${JSON.stringify(signCard(offerBody, attacker, opts), null, 2)}\n`);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    const a2aPath = path.join(siteDir, A2A_CARD_REL);
    try {
      const a2a = JSON.parse(await readFile(a2aPath, "utf8"));
      await writeFile(a2aPath, `${JSON.stringify(signA2ACard(a2a, attacker), null, 2)}\n`);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
  } else if (mode !== "hash-only") {
    throw new Error(`Unknown forge mode ${mode}`);
  }
  await writeFile(cardPath, `${JSON.stringify(out, null, 2)}\n`);
  return { file, oldHash, newHash: net.sha256, mode, oldKid, newKid };
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  const args = process.argv.slice(2);
  const hashOnly = args.includes("--hash-only");
  const [siteDir, line] = args.filter((a) => a !== "--hash-only");
  if (!siteDir || !line) {
    console.error('Usage: make-forged.mjs <built-site-dir> "<injected line>" [--hash-only]');
    process.exit(2);
  }
  forgeSite(siteDir, line, { mode: hashOnly ? "hash-only" : "resign" }).then(
    (r) => console.log(`edited ${r.file}; card hash ${r.oldHash.slice(0, 12)}... -> ${r.newHash.slice(0, 12)}...; ${r.mode === "resign" ? `re-signed with attacker kid ${r.newKid.slice(0, 10)}... (was ${r.oldKid.slice(0, 10)}...)` : "old signature kept (now broken)"}`),
    (error) => {
      console.error(error.message);
      process.exit(1);
    },
  );
}
