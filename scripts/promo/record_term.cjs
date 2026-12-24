#!/usr/bin/env node
// Replays REAL saved terminal output (eval.txt, verify.txt captured from actual runs on the
// live sites) in a terminal-styled page and records it. Usage: node record_term.cjs <termdir>
const fs = require('fs'); const path = require('path'); const { spawn } = require('child_process');
const puppeteer = require(path.join(__dirname, '../../node_modules/puppeteer-core'));
const DIR = process.argv[2]; const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const browser = await puppeteer.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', headless: 'new', args: ['--force-device-scale-factor=1'] });
  const page = await browser.newPage();
  await page.setViewport({ width: 1280, height: 720, deviceScaleFactor: 1.5 });
  const clips = [
    { name: 's7_eval', cmd: 'npm run eval:attacks', file: 'eval.txt', skip: 4, line: 70, hold: 6 },
    { name: 's7_verify', cmd: 'npm run verify -- https://pqtrust-quick.vercel.app/ --pins https://pqtrust.hero-apps.com/agent-manifest.json', file: 'verify.txt', skip: 0, line: 160, hold: 5 },
  ];
  for (const c of clips) {
    await page.goto('file://' + path.join(DIR, 'term.html'));
    const lines = fs.readFileSync(path.join(DIR, c.file), 'utf8').split('\n').slice(c.skip).filter((l, i, a) => !(l === '' && a[i - 1] === ''));
    const file = path.join(DIR, `${c.name}.mp4`);
    const ff = spawn('/opt/homebrew/bin/ffmpeg', ['-y', '-use_wallclock_as_timestamps', '1', '-f', 'image2pipe', '-vcodec', 'mjpeg', '-i', '-', '-vf', 'scale=1920:1080', '-fps_mode', 'cfr', '-r', '30', '-c:v', 'libx264', '-crf', '18', '-pix_fmt', 'yuv420p', file]);
    ff.stderr.on('data', () => {}); const closed = new Promise((r) => ff.on('close', r));
    const cdp = await page.target().createCDPSession();
    cdp.on('Page.screencastFrame', async ({ data, sessionId }) => { try { ff.stdin.write(Buffer.from(data, 'base64')); await cdp.send('Page.screencastFrameAck', { sessionId }); } catch {} });
    await cdp.send('Page.startScreencast', { format: 'jpeg', quality: 92 });
    await page.evaluate((cmd, lines, line) => window.play(cmd, lines, { line }), c.cmd, lines, c.line);
    await sleep(c.hold * 1000);
    await cdp.send('Page.stopScreencast'); await cdp.detach(); ff.stdin.end(); await closed;
    console.log('ok', c.name);
  }
  await Promise.race([browser.close(), sleep(4000)]); process.exit(0);
})();
