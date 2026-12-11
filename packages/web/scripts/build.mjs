// Build the browser bundles with esbuild 0.28.2.
//   dist/pq-agent-trust.js        ESM, all exports, registers <pq-agent-badge> on import
//   dist/pq-agent-trust.min.js    same, minified
//   dist/pq-agent-badge.min.js    single classic-script file for CDNs: registers the element and
//                                 sets window.PQAgentTrust (no type="module" needed)
// Uses the esbuild JS API when it is installed, otherwise `npx esbuild@0.28.2`.
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const entry = join(root, 'src/index.js');
const dist = join(root, 'dist');
mkdirSync(dist, { recursive: true });
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const banner = `/*! @pq-agent-trust/web ${pkg.version} | Apache-2.0 | bundles @noble/post-quantum, @noble/curves, @noble/hashes (MIT, Paul Miller) */`;

const builds = [
  { out: 'pq-agent-trust.js', format: 'esm', minify: false },
  { out: 'pq-agent-trust.min.js', format: 'esm', minify: true },
  { out: 'pq-agent-badge.min.js', format: 'iife', minify: true, globalName: 'PQAgentTrust' },
];

let esbuild = null;
try { esbuild = await import('esbuild'); } catch { /* fall back to npx */ }

for (const b of builds) {
  const outfile = join(dist, b.out);
  const common = { platform: 'browser', target: 'es2022', legalComments: 'none' };
  if (esbuild) {
    await esbuild.build({
      entryPoints: [entry], bundle: true, outfile, format: b.format, minify: b.minify,
      globalName: b.globalName, banner: { js: banner }, sourcemap: b.minify ? 'linked' : false,
      absWorkingDir: root, ...common,
    });
  } else {
    const args = ['--yes', 'esbuild@0.28.2', entry, '--bundle', `--outfile=${outfile}`, `--format=${b.format}`,
      `--platform=${common.platform}`, `--target=${common.target}`, `--legal-comments=${common.legalComments}`,
      `--banner:js=${banner}`];
    if (b.minify) args.push('--minify', '--sourcemap=linked');
    if (b.globalName) args.push(`--global-name=${b.globalName}`);
    execFileSync('npx', args, { cwd: root, stdio: ['ignore', 'inherit', 'inherit'] });
  }
  const bytes = readFileSync(outfile);
  console.log(`${b.out.padEnd(24)} ${(statSync(outfile).size / 1024).toFixed(1).padStart(7)} KB  gzip ${(gzipSync(bytes, { level: 9 }).length / 1024).toFixed(1)} KB`);
}
