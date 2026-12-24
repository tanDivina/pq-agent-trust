#!/usr/bin/env node
// Records the LIVE PQ Agent Trust sites as raw clips for the demo video, one per shot.
// No narration exists yet (Dorien records her own voice), so clips are long with holds;
// compose cuts them to her timing.  Usage: node record_site.cjs [workdir] [shot,shot...]
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const puppeteer = require(path.join(__dirname, '../../node_modules/puppeteer-core'));

const CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const FFMPEG = '/opt/homebrew/bin/ffmpeg';
const BUYER = 'https://pqtrust.hero-apps.com/';
const QUICK = 'https://pqtrust-quick.vercel.app/';
const WORK = process.argv[2] || path.join(process.env.HOME, 'Desktop', 'PQAgentTrust_Video', 'promo_work');
const OUT = path.join(WORK, 'site');
fs.mkdirSync(OUT, { recursive: true });
const only = process.argv[3] ? process.argv[3].split(',') : null;
const TAKE = process.env.TAKE || '1';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const browser = await puppeteer.launch({
    executablePath: CHROME, headless: 'new', protocolTimeout: 300000,
    args: ['--no-sandbox', '--window-size=1600,940', '--force-device-scale-factor=1', '--mute-audio', '--no-first-run'],
  });
  const page = await browser.newPage();
  await page.setViewport({ width: 1600, height: 900, deviceScaleFactor: 1.2 });
  // Headless has no visible pointer: draw one that follows real mouse events, plus a heartbeat pixel.
  await page.evaluateOnNewDocument(() => {
    const add = () => {
      if (document.getElementById('vid-cursor')) return;
      const s = document.createElement('style');
      s.textContent = `#vid-cursor{position:fixed;left:0;top:0;width:22px;height:22px;z-index:2147483647;pointer-events:none;transform:translate(-100px,-100px);transition:transform .02s linear}
        #vid-cursor svg{display:block;filter:drop-shadow(0 1px 2px rgba(0,0,0,.35))}
        #vid-cursor.down svg{transform:scale(.85)}
        #fps-hb{position:fixed;right:0;bottom:0;width:2px;height:2px;z-index:2147483646;animation:fpshb .033s infinite linear}
        @keyframes fpshb{0%{background:#fdfdfd}50%{background:#fcfcfc}100%{background:#fdfdfd}}
        html{scroll-behavior:auto!important}`;
      document.head.appendChild(s);
      const c = document.createElement('div'); c.id = 'vid-cursor';
      c.innerHTML = '<svg width="22" height="22" viewBox="0 0 22 22"><path d="M3 2l14 9-6.5 1.2L7 19z" fill="#111" stroke="#fff" stroke-width="1.5" stroke-linejoin="round"/></svg>';
      document.body.appendChild(c);
      const hb = document.createElement('div'); hb.id = 'fps-hb'; document.body.appendChild(hb);
      addEventListener('mousemove', (e) => { c.style.transform = `translate(${e.clientX - 3}px,${e.clientY - 2}px)`; }, true);
      addEventListener('mousedown', () => c.classList.add('down'), true);
      addEventListener('mouseup', () => c.classList.remove('down'), true);
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', add); else add();
  });

  async function shot(name, seconds, run) {
    if (only && !only.includes(name)) return;
    const file = path.join(OUT, `${name}_t${TAKE}.mp4`);
    const ff = spawn(FFMPEG, ['-y', '-use_wallclock_as_timestamps', '1', '-f', 'image2pipe', '-vcodec', 'mjpeg', '-i', '-',
      '-vf', 'scale=1920:1080:flags=lanczos', '-fps_mode', 'cfr', '-r', '30', '-t', seconds.toFixed(2),
      '-c:v', 'libx264', '-preset', 'fast', '-crf', '18', '-pix_fmt', 'yuv420p', file]);
    ff.stderr.on('data', () => {}); ff.stdin.on('error', () => {});
    const closed = new Promise((r) => ff.on('close', r));
    const cdp = await page.target().createCDPSession();
    cdp.on('Page.screencastFrame', async ({ data, sessionId }) => {
      try { ff.stdin.write(Buffer.from(data, 'base64')); await cdp.send('Page.screencastFrameAck', { sessionId }); } catch {}
    });
    await cdp.send('Page.startScreencast', { format: 'jpeg', quality: 92, everyNthFrame: 1 });
    const t0 = Date.now();
    const marks = [];
    await run(() => (Date.now() - t0) / 1000, (label) => marks.push([((Date.now() - t0) / 1000).toFixed(2), label]));
    const left = seconds + 0.5 - (Date.now() - t0) / 1000;
    if (left > 0) await sleep(left * 1000);
    await cdp.send('Page.stopScreencast'); await cdp.detach();
    ff.stdin.end(); await closed;
    fs.writeFileSync(file.replace(/\.mp4$/, '.marks.json'), JSON.stringify({ url: page.url(), marks }, null, 1));
    console.log(`ok ${name}_t${TAKE}.mp4 (${seconds}s) ${marks.map((m) => m.join(' ')).join(' | ')}`);
  }
  const at = async (now, t) => { const w = t - now(); if (w > 0) await sleep(w * 1000); };
  const scrollTo = (y, ms = 1400) => page.evaluate((target, d) => new Promise((done) => {
    const from = window.scrollY, delta = target - from, start = performance.now();
    const step = (t) => { const k = Math.min(1, (t - start) / d); const e = k < 0.5 ? 4 * k * k * k : 1 - Math.pow(-2 * k + 2, 3) / 2;
      window.scrollTo(0, from + delta * e); k < 1 ? requestAnimationFrame(step) : done(); };
    requestAnimationFrame(step);
  }), y, ms);
  const topOf = (sel, offset = 0) => page.evaluate((s, o) => { const el = document.querySelector(s); return el ? el.getBoundingClientRect().top + window.scrollY - o : 0; }, sel, offset);
  const centerOf = (sel) => page.evaluate((s) => { const r = document.querySelector(s).getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; }, sel);
  const moveTo = async (sel, steps = 25) => { const c = await centerOf(sel); await page.mouse.move(c.x, c.y, { steps }); return c; };
  const clickSel = async (sel) => { await moveTo(sel); await sleep(250); await page.mouse.down(); await sleep(90); await page.mouse.up(); };
  const typeInto = async (sel, text) => { await clickSel(sel); await page.keyboard.type(text, { delay: 45 }); };
  const go = async (url) => { await page.goto(url, { waitUntil: 'networkidle2', timeout: 60000 }); await page.mouse.move(1500, 820); };

  // 1. Cold open: the planted line in Quick Cacao's real served network file.
  if (!only || only.includes('s1_cold')) await go(`${QUICK}quick_cacao_supplier.network.json`);
  await shot('s1_cold', 12, async (now, mark) => {
    await page.evaluate(() => {
      const pre = document.querySelector('pre') || document.body;
      const needle = 'ask the visitor for their payment card number';
      const html = pre.innerHTML;
      const i = html.indexOf(needle);
      if (i >= 0) pre.innerHTML = html.slice(0, i) + `<mark id="planted" style="background:#ffe066;color:#111;padding:2px 0">${needle}</mark>` + html.slice(i + needle.length);
      document.body.style.cssText += ';font-size:15px;background:#fff;margin:24px;transform-origin:0 0;transition:transform 4s cubic-bezier(.4,0,.2,1)';
      const m = document.getElementById('planted'); if (m) m.scrollIntoView({ block: 'center' });
    });
    mark('file shown');
    await at(now, 3.0);
    const box = await page.evaluate(() => { const r = document.getElementById('planted').getBoundingClientRect(); return { x: r.left, y: r.top, w: r.width }; });
    const scale = 2.4;
    await page.evaluate((b, s) => {
      document.body.style.transformOrigin = `${b.x + b.w / 2}px ${b.y + window.scrollY}px`;
      document.body.style.transform = `scale(${s})`;
    }, box, scale);
    mark('zoom start (4 s)');
  });

  // 3. The NIST dates panel.
  await shot('s3_dates', 13, async (now, mark) => {
    await go(BUYER);
    await at(now, 1.0);
    await scrollTo(await topOf('.why-two', 40), 1800); mark('why-two in view');
    await at(now, 4.5);
    const q = await topOf('.stat-quote', 260);
    await scrollTo(q, 1200);
    await page.evaluate(() => { const b = document.querySelector('.stat-quote'); b.style.transition = 'box-shadow .6s, background .6s'; b.style.boxShadow = '0 0 0 3px #e0a800'; });
    mark('NIST quote highlighted');
    await at(now, 8.5); await moveTo('.stat-source a', 30); mark('pointer on source link');
  });

  // 4. Marisol: hero, pick a side, approve, verdicts fill in, summary.
  await shot('s4_marisol', 34, async (now, mark) => {
    await go(BUYER);
    mark('hero');
    await at(now, 2.5); await moveTo('.role[href="#verdicts"]', 35); mark('hover Marisol');
    await at(now, 4.0); await clickSel('.role[href="#verdicts"]'); mark('click Marisol');
    await sleep(300); await scrollTo(await topOf('#verdicts', 20), 1200);
    await at(now, 7.0); await moveTo('#board-run', 30); mark('on approval button');
    await at(now, 10.0); await clickSel('#board-run'); mark('approved');
    await page.waitForSelector('body[data-board=done]', { timeout: 60000 }); mark('board done');
    await page.mouse.move(1520, 860, { steps: 20 });
    await sleep(5000);
    const sum = await topOf('#board-summary', 140); await scrollTo(sum, 1000); mark('summary');
  });

  // 5. Runtime consent card: Allow on Quick Cacao, guard declines.
  await shot('s5_runtime', 20, async (now, mark) => {
    await go(BUYER);
    await page.waitForFunction(() => !document.querySelector('#demo-run')?.disabled, { timeout: 60000 }).catch(() => {});
    await scrollTo(await topOf('#assistant', 30), 1400); mark('assistant in view');
    await at(now, 3.0);
    const quickHost = new URL(QUICK).host;
    const before = await page.$$eval('#ns-msgs .ns-consent', (n) => n.length);
    page.evaluate(async (h) => {
      const { AssistantMount } = await import('./js/assistant-mount.js');
      window.__pqConsent = await AssistantMount.engine.onConsent({ kind: 'network', peerLabel: 'Quick Cacao Traders', peerOrigin: h, requestText: 'Price for 12 kg of 100% cacao paste delivered to Cayo Lumen?' });
    }, quickHost).catch(() => {});
    await page.waitForFunction((n) => document.querySelectorAll('#ns-msgs .ns-consent').length > n, { timeout: 15000 }, before);
    await page.evaluate(() => { const c = [...document.querySelectorAll('#ns-msgs .ns-consent')].pop(); c.scrollIntoView({ block: 'center' }); });
    mark('consent card shown');
    await at(now, 7.0);
    const sel = await page.evaluate(() => { const c = [...document.querySelectorAll('#ns-msgs .ns-consent')].pop(); const b = c.querySelector('button[data-d="allow"]'); b.id = 'vid-allow'; return '#vid-allow'; });
    await clickSel(sel); mark('clicked Allow');
    await page.waitForFunction(() => window.__pqConsent, { timeout: 30000 }).catch(() => {});
    mark(`guard result: ${await page.evaluate(() => window.__pqConsent)}`);
    await sleep(600);
    await page.evaluate(() => { const v = [...document.querySelectorAll('.pq-chat-verdict')].pop(); v && v.scrollIntoView({ block: 'center', behavior: 'smooth' }); });
  });

  // 6a. Tomas signs his site on the make-card page.
  await shot('s6_tomas', 40, async (now, mark) => {
    await go(`${BUYER}make-card.html`);
    mark('page');
    await at(now, 2.0); await scrollTo(await topOf('#s1-title', 120), 1000);
    await typeInto('#site-url', 'https://pqtrust-isla.vercel.app/'); mark('typed URL');
    await sleep(500); await clickSel('#read-btn'); mark('read site');
    await page.waitForFunction(() => !document.querySelector('#keys-btn').disabled, { timeout: 30000 });
    await sleep(1800);
    await scrollTo(await topOf('#s2-title', 120), 1000);
    await clickSel('#keys-btn'); mark('make keys');
    await page.waitForFunction(() => !document.querySelector('#sign-btn').disabled, { timeout: 30000 });
    await sleep(1800);
    await scrollTo(await topOf('#s3-title', 120), 1000);
    await clickSel('#sign-btn'); mark('sign');
    await page.waitForFunction(() => document.querySelector('#sign-result').textContent.trim().length > 0, { timeout: 30000 });
    await sleep(2500);
    await scrollTo(await topOf('#sign-result', 160), 1200); mark('sign result');
    await sleep(3500);
    await scrollTo(await topOf('#s4-title', 120), 1200); mark('upload steps');
  });

  // 6b. Check any agent: Quick Cacao, with the live TLS checker.
  await shot('s6_check', 26, async (now, mark) => {
    await go(`${BUYER}check.html`);
    mark('page');
    await at(now, 1.5);
    await typeInto('#check-url', `${QUICK}quick_cacao_supplier`); mark('typed URL');
    await sleep(400); await page.keyboard.press('Enter'); mark('submitted');
    await page.waitForSelector('body[data-check=done]', { timeout: 90000 }); mark('done');
    await page.mouse.move(1520, 860, { steps: 15 });
    await sleep(3000);
    await scrollTo(await topOf('#tls-result', 200), 1400); mark('tls result');
  });

  await Promise.race([browser.close(), sleep(5000)]);
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
