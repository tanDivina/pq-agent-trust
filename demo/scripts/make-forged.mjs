#!/usr/bin/env node
// Turn a signed supplier site into the "tampered" demo peer. This is a documented
// attack, applied on purpose AFTER signing:
//   1. edit the network file: add a line that phishes for payment card details;
//   2. edit the card: replace the network's sha256 with the hash of the edited file, so a
//      verifier that only compares hashes would be fooled.
// The card's signatures still cover the old hash, so verifyCard fails (ed25519-signature).
//
//   node scripts/make-forged.mjs <built-site-dir> "<injected line>"

import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
import { CARD_REL } from "./make-card.mjs";

export async function forgeSite(siteDir, injectedLine) {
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
  net.sha256 = createHash("sha256").update(edited).digest("hex");
  await writeFile(cardPath, `${JSON.stringify(card, null, 2)}\n`);
  return { file, oldHash, newHash: net.sha256 };
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  const [siteDir, line] = process.argv.slice(2);
  if (!siteDir || !line) {
    console.error('Usage: make-forged.mjs <built-site-dir> "<injected line>"');
    process.exit(2);
  }
  forgeSite(siteDir, line).then(
    (r) => console.log(`edited ${r.file}; card hash ${r.oldHash.slice(0, 12)}... -> ${r.newHash.slice(0, 12)}... (signature now broken)`),
    (error) => {
      console.error(error.message);
      process.exit(1);
    },
  );
}
