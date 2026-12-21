// "Make your card": a self-serve PQ Agent Card maker. Everything runs in this tab: the
// site's public files are read with credentials omitted, keys are generated here, the card
// is signed here and verified here with the real verifier. Secret keys live only in the
// `state` object below until the visitor clicks the key download; they are never stored,
// logged or sent anywhere.
import { makeCard as mc, renderVerdict, verifyPeer, el, mark, loadConfig } from "./pqat.js";

const $ = (sel) => document.querySelector(sel);
const status = $("#mc-status");
const siteForm = $("#site-form");
const siteInput = $("#site-url");
const siteBox = $("#site-result");
const keysBtn = $("#keys-btn");
const keysBox = $("#keys-result");
const signBtn = $("#sign-btn");
const signBox = $("#sign-result");
const placeBox = $("#place-result");
const daysInput = $("#days");
const pointerBox = $("#add-pointer");
const resignForm = $("#resign-form");
const resignBox = $("#resign-result");

const state = { site: null, keys: null, kid: null, made: null, checker: "" };

function say(text) {
  status.textContent = text;
}

function kb(n) {
  return n < 1024 ? `${n} B` : `${(n / 1024).toFixed(1)} KB`;
}

function notice(kind, text) {
  return el("div", { class: `notice notice-${kind}`, role: kind === "bad" ? "alert" : null }, mark(kind === "bad" ? "refused" : kind === "ok" ? "verified" : "info", 20), el("p", { text }));
}

function download(name, text, type = "application/json") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = el("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadButton(label, name, getText, cls = "") {
  const button = el("button", { type: "button", class: cls || null, text: label });
  button.addEventListener("click", () => {
    download(name, getText());
    say(`Downloaded ${name}.`);
  });
  return button;
}

function codeBlock(text, label) {
  const pre = el("pre", { class: "cmd", tabindex: "0", "aria-label": label });
  pre.append(el("code", { text }));
  return pre;
}

// ---------------------------------------------------------------- step 1

function fileTable(site) {
  const table = el("table", { class: "quotes mc-files" });
  table.append(el("caption", { class: "visually-hidden", text: "Agent files found on your site" }));
  table.append(el("thead", {}, el("tr", {}, el("th", { scope: "col", text: "File" }), el("th", { scope: "col", text: "Size" }), el("th", { scope: "col", text: "SHA-256" }))));
  const body = el("tbody");
  const row = (name, url, size, hash) => body.append(el("tr", {},
    el("td", {}, el("a", { href: url, target: "_blank", rel: "noopener", text: name })),
    el("td", { text: kb(size) }),
    el("td", {}, el("code", { class: "mc-hash", title: hash, text: `${hash.slice(0, 16)}...` }))));
  row("agent-manifest.json", site.manifest.url, site.manifest.size, site.manifest.sha256);
  for (const n of site.networks) row(`${n.name} (network)`, n.url, n.size, n.sha256);
  table.append(body);
  return el("div", { class: "mc-scroll" }, table);
}

async function readMySite(event) {
  event?.preventDefault();
  let base;
  try {
    base = mc.parseSiteUrl(siteInput.value);
  } catch (error) {
    siteBox.replaceChildren(notice("bad", error.message));
    say(error.message);
    siteInput.focus();
    return;
  }
  state.site = null;
  state.made = null;
  signBox.replaceChildren();
  placeBox.replaceChildren(el("p", { class: "muted", text: "Sign your card first. The upload steps for your site appear here." }));
  signBtn.disabled = true;
  say(`Reading ${base}agent-manifest.json...`);
  siteBox.replaceChildren(el("p", { class: "muted", text: "Reading your public files..." }));
  let site;
  try {
    site = await mc.readSite(base);
  } catch (error) {
    siteBox.replaceChildren(notice("bad", error.message));
    say("Could not read your manifest. See the message under step 1.");
    keysBtn.disabled = !state.keys ? true : keysBtn.disabled;
    return;
  }
  const where = mc.placement(site.siteBase);
  const parts = [
    el("p", { class: "mc-found" }, mark("verified", 18), el("span", { text: ` Found ${site.networks.length} network file${site.networks.length === 1 ? "" : "s"} at ${site.siteBase}${where.subPath ? " (a site in a folder)" : ""}.` })),
    fileTable(site),
  ];
  for (const p of site.problems) parts.push(notice("bad", p.message));
  const pointer = mc.pointerState(site.manifest.json, site.siteBase);
  if (pointer === "ok") {
    parts.push(el("p", { class: "small", text: "Your manifest already points to the card location, so it stays exactly as it is." }));
    pointerBox.checked = false;
    pointerBox.disabled = true;
  } else {
    pointerBox.disabled = false;
    pointerBox.checked = true;
    parts.push(el("p", { class: "small muted", text: pointer === "other"
      ? "Your manifest points pq_trust.card somewhere else. Step 3 replaces it with the standard location unless you untick the box."
      : "Your manifest has no pq_trust.card pointer yet. Step 3 can add it for you." }));
  }
  siteBox.replaceChildren(...parts);
  const usable = site.networks.length > 0 && !site.problems.length;
  if (!usable) {
    say("Fix the problems under step 1, upload, then read your site again. A card can only fingerprint files that load.");
    return;
  }
  state.site = site;
  keysBtn.disabled = false;
  signBtn.disabled = !state.keys;
  say(`Read ${1 + site.networks.length} files from ${where.host}. Next: make your keys.`);
}

// ---------------------------------------------------------------- step 2

function makeKeys() {
  if (state.keys && !confirm("Make new keys? Partners who pinned your current key id would stop trusting a card signed with new keys.")) return;
  state.keys = mc.generateKeys();
  const kid = mc.kidOf(state.keys);
  state.kid = kid;
  keysBox.replaceChildren(
    el("p", {}, mark("verified", 18), el("span", { text: " Keys made in this tab." })),
    el("dl", { class: "facts" },
      el("dt", { text: "Your key id" }), el("dd", {}, el("code", { text: kid })),
      el("dt", { text: "Public keys" }), el("dd", { text: "Ed25519 (32 bytes) and ML-DSA-65 (1952 bytes), both go into the card" })),
    el("p", { class: "small muted", text: "Share the key id with partners: they pin it, and from then on only a card signed by these keys is trusted for your site." }),
  );
  keysBtn.textContent = "Make new keys";
  signBtn.disabled = !state.site;
  say("Keys made. Next: sign your card.");
}

// ---------------------------------------------------------------- step 3

async function signMyCard() {
  if (!state.site || !state.keys) return;
  const site = state.site;
  const addPointer = pointerBox.checked && !pointerBox.disabled;
  const manifestOut = addPointer ? mc.addPointer(site.manifest.text) : site.manifest.text;
  const manifestBytes = new TextEncoder().encode(manifestOut);
  const days = mc.clampDays(daysInput.value);
  daysInput.value = String(days);
  say("Signing your card...");
  let card;
  try {
    card = mc.makeSiteCard({ siteBase: site.siteBase, manifestBytes, manifest: JSON.parse(manifestOut), networks: site.networks, keys: state.keys, days, checker: state.checker });
  } catch (error) {
    signBox.replaceChildren(notice("bad", `Could not sign: ${error.message}`));
    say("Signing failed.");
    return;
  }
  const verdict = await mc.verifyInMemory({ card, siteBase: site.siteBase, manifestBytes, networks: site.networks });
  state.made = { card, manifestOut, manifestChanged: addPointer, verdict };
  renderMade(signBox, state.made, site.siteBase, state.keys);
  renderPlacement();
  say(verdict.decision === "allow" ? "Card signed and verified (pq-hybrid). Download your files below." : `Card signed, but the local check says: ${verdict.reason}`);
}

function renderMade(box, made, siteBase, keys) {
  const where = mc.placement(siteBase);
  const verdictBox = renderVerdict(made.verdict, { title: "Checked in this tab", host: where.host });
  const files = el("div", { class: "mc-downloads" });
  files.append(
    el("div", { class: "mc-dl" },
      el("h3", { text: "Your card" }),
      el("p", { class: "small", text: `Public. Upload to ${where.cardPath}.` }),
      downloadButton("Download pq-agent-card.json", "pq-agent-card.json", () => `${JSON.stringify(made.card, null, 2)}\n`)),
  );
  if (made.manifestChanged) {
    files.append(el("div", { class: "mc-dl" },
      el("h3", { text: "Your updated manifest" }),
      el("p", { class: "small", text: "Public. Replaces your agent-manifest.json. It now holds the card pointer, and the card is signed over this exact file." }),
      downloadButton("Download agent-manifest.json", "agent-manifest.json", () => made.manifestOut)));
  }
  if (keys) {
    files.append(el("div", { class: "mc-dl mc-secret" },
      el("h3", { text: "Your private key file" }),
      el("p", { class: "small" }, el("strong", { text: "Keep this secret. Never publish it." }), el("span", { text: " Anyone with it can sign cards as you. Store it like a password; you need it to sign again after an edit." })),
      downloadButton("Download private key file", mc.keyFileName(siteBase), () => mc.keysToFile(keys, siteBase), "mc-secret-btn")));
  }
  box.replaceChildren(
    el("p", { class: "mc-verified-line" }, mark(made.verdict.decision === "allow" ? "verified" : "refused", 20),
      el("strong", { text: made.verdict.decision === "allow" ? ` Verified (${made.verdict.level}) against your files, before anything leaves this tab.` : ` Not verified: ${made.verdict.reason}` })),
    files,
    el("details", { class: "json" }, el("summary", { text: "What the verifier checked" }), verdictBox),
    el("details", { class: "json" }, el("summary", { text: "View card JSON" }), el("pre", { text: JSON.stringify(made.card, null, 2) })),
  );
}

// ---------------------------------------------------------------- step 4

function renderPlacement() {
  const site = state.site;
  const made = state.made;
  if (!site || !made) return;
  const where = mc.placement(site.siteBase);
  const isGithub = /\.github\.io$/i.test(where.host.replace(/:\d+$/, ""));
  const steps = el("ol", { class: "mc-place" });
  steps.append(el("li", {}, el("span", { text: where.subPath
    ? `In the folder that holds agent-manifest.json (${where.folder}), make a folder named `
    : "At the top of your site, next to agent-manifest.json, make a folder named " }), el("code", { text: ".well-known" }),
    el("span", { text: " and put pq-agent-card.json in it. It must load at " }), el("a", { href: where.cardUrl, target: "_blank", rel: "noopener", text: where.cardUrl }), el("span", { text: "." })));
  if (made.manifestChanged) {
    steps.append(el("li", { text: "Replace agent-manifest.json with the one you downloaded. Upload it in the same go as the card: the card fingerprints this new manifest, so the old one no longer matches." }));
  } else {
    steps.append(el("li", { text: "Leave agent-manifest.json as it is. Agents find the card next to it." }));
  }
  steps.append(el("li", {}, el("strong", { text: "Do not upload the key file." }), el("span", { text: " Keep it somewhere private, such as a password manager." })));
  const gh = el("div", { class: `mc-note${isGithub ? " mc-note-strong" : ""}` },
    el("h3", { text: isGithub ? "GitHub Pages: one more file" : "If you host on GitHub Pages" }),
    el("p", {}, el("span", { text: "Publishing from a branch runs Jekyll, which skips folders whose names start with a dot, so .well-known would quietly go missing. Add an empty file named " }), el("code", { text: ".nojekyll" }),
      el("span", { text: " at the top of the published branch or folder. If you publish with a GitHub Actions workflow instead, set " }), el("code", { text: "include-hidden-files: true" }),
      el("span", { text: " on actions/upload-pages-artifact, which leaves dot-folders out by default." })));
  const hand = el("details", { class: "mc-hand" },
    el("summary", { text: "Rather edit the manifest by hand?" }),
    el("p", { text: "Add this block at the top level of agent-manifest.json, next to \"networks\" (if you already have a pq_trust block, add only the \"card\" line to it):" }),
    codeBlock(mc.pointerSnippet(), "Manifest snippet"),
    el("p", { text: "Then publish the edited manifest, read your site again in step 1 and sign again in step 3. Order matters: the card fingerprints the manifest, so it must be signed after the edit, not before." }));

  const liveBtn = el("button", { type: "button", text: "Check my live files now" });
  const liveBox = el("div", { class: "mc-out", "aria-live": "polite" });
  liveBtn.addEventListener("click", () => checkLive(liveBox));
  const checkUrl = `check.html?url=${encodeURIComponent(site.siteBase)}`;
  placeBox.replaceChildren(
    steps, gh, hand,
    el("h3", { text: "After you upload" }),
    el("p", { text: "Hosts can take a minute to publish. Then check the live files with your key id pinned, the way a partner would:" }),
    el("div", { class: "hero-actions" }, liveBtn, el("a", { class: "button mc-ghost-link", href: checkUrl, text: "Open the full check page" })),
    el("p", { class: "small muted", text: "The full check page also tests your TLS. It has no pin for your site, so a good card shows there as verified but unpinned. That is expected: pinning is what your partners do with your key id." }),
    liveBox,
  );
}

async function checkLive(box) {
  const site = state.site;
  const kid = state.made && state.made.card.keys.kid;
  if (!site || !kid) return;
  box.replaceChildren(el("p", { class: "muted", text: "Reading your live files..." }));
  say("Checking your live files...");
  const verdict = await verifyPeer({ siteBase: site.siteBase, pinnedKids: [kid], policy: { require: "pq-hybrid", on_missing_card: "refuse" } });
  box.replaceChildren(renderVerdict(verdict, { title: "Your live site", host: mc.placement(site.siteBase).host }));
  say(verdict.decision === "allow" ? "Your live card verified (pq-hybrid)." : `Live check: ${verdict.reason}`);
}

// ---------------------------------------------------------------- step 5

async function resign(event) {
  event.preventDefault();
  const file = $("#key-file").files[0];
  if (!file) {
    resignBox.replaceChildren(notice("bad", "Choose your key file first."));
    return;
  }
  let base;
  try {
    base = mc.parseSiteUrl(siteInput.value);
  } catch (error) {
    resignBox.replaceChildren(notice("bad", `Enter your site address in step 1 first. ${error.message}`));
    return;
  }
  let loaded;
  try {
    loaded = mc.keysFromFile(await file.text());
  } catch (error) {
    resignBox.replaceChildren(notice("bad", error.message));
    return;
  }
  say("Reading your current files...");
  let site;
  try {
    site = await mc.readSite(base);
  } catch (error) {
    resignBox.replaceChildren(notice("bad", error.message));
    say("Could not read your manifest.");
    return;
  }
  if (!site.networks.length || site.problems.length) {
    resignBox.replaceChildren(...site.problems.map((p) => notice("bad", p.message)), notice("bad", "Fix these, upload, and try again."));
    return;
  }
  const pointer = mc.pointerState(site.manifest.json, site.siteBase);
  const addPointer = pointer !== "ok" && pointerBox.checked;
  const manifestOut = addPointer ? mc.addPointer(site.manifest.text) : site.manifest.text;
  const manifestBytes = new TextEncoder().encode(manifestOut);
  const card = mc.makeSiteCard({ siteBase: site.siteBase, manifestBytes, manifest: JSON.parse(manifestOut), networks: site.networks, keys: loaded.keys, days: mc.clampDays(daysInput.value), checker: state.checker });
  const verdict = await mc.verifyInMemory({ card, siteBase: site.siteBase, manifestBytes, networks: site.networks });
  const made = { card, manifestOut, manifestChanged: addPointer, verdict };
  // The key file is not offered again (the visitor already has it).
  renderMade(resignBox, made, site.siteBase, null);
  const notes = [el("p", { class: "small", text: `Same key id as before (${loaded.kid.slice(0, 12)}...), so existing pins keep working. Upload the new card to ${mc.placement(site.siteBase).cardPath}${addPointer ? " together with the new manifest" : ""}.` })];
  if (loaded.site && loaded.site !== site.siteBase) notes.push(notice("info", `This key file was made for ${loaded.site}. That is allowed, but partners usually expect one key per site.`));
  resignBox.prepend(...notes);
  say(verdict.decision === "allow" ? "New card signed with your saved key and verified (pq-hybrid)." : `Signed, but the local check says: ${verdict.reason}`);
}

// ---------------------------------------------------------------- init

async function init() {
  const config = await loadConfig();
  // Only a public https checker goes into a card; a local one would mean nothing to others.
  state.checker = typeof config.checker === "string" && config.checker.startsWith("https://") ? config.checker : "";
  const quick = $("#site-quick");
  const scenarios = Object.values(config.scenarios || {});
  for (const s of scenarios.filter((x) => !/tamper/i.test(x.role || "")).slice(0, 2)) {
    const label = ((config.examples || []).find((e) => e.url.startsWith(s.page)) || {}).label || s.id;
    const b = el("button", { type: "button", class: "chip", text: label });
    b.addEventListener("click", () => {
      siteInput.value = s.page;
      readMySite();
    });
    quick.append(b);
  }
  if (!quick.querySelector("button")) quick.hidden = true;
  const params = new URLSearchParams(location.search);
  if (params.get("url")) {
    siteInput.value = params.get("url");
    readMySite();
  }
}

siteForm.addEventListener("submit", readMySite);
keysBtn.addEventListener("click", makeKeys);
signBtn.addEventListener("click", signMyCard);
resignForm.addEventListener("submit", resign);
// Secrets go with the tab: drop the in-memory keys when the page is left.
window.addEventListener("pagehide", () => {
  state.keys = null;
});
init();
