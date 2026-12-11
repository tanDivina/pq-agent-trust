#!/usr/bin/env node
// Serve every built demo site on its own port (sites.config.mjs), on loopback only, with
// the CORS header the open agentic web spec asks for on public agent files.
//
//   node scripts/serve.mjs [--log]     (--log prints every request, to show that nothing
//                                      reaches a supplier before the visitor allows it)

import http from "node:http";
import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { DIST_DIR, SITES } from "../sites.config.mjs";

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".woff2": "font/woff2",
  ".hocon": "text/plain; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
};

// Never serve these, even if someone copies them into dist/ by mistake.
const BLOCKED = [/(^|\/)\.keys(\/|$)/, /\.key\.json$/, /(^|\/)\.env/, /\.(py|sh|command|bat)$/, /(^|\/)vercel\.json$/];

function isPublicAgentFile(rel) {
  return /^(agent-manifest\.json|agent-mcp\.json|links\.json|offer\.json|[^/]+\.network\.json|\.well-known\/.*|bridge\/.*|js\/.*|runtime\/.*)$/.test(rel);
}

export function createSiteServer(root, { log = false, name = "" } = {}) {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://local");
    let rel = decodeURIComponent(url.pathname).replace(/^\/+/, "");
    if (rel === "" || rel.endsWith("/")) rel += "index.html";
    const file = path.resolve(root, rel);
    const deny = (code, text) => {
      res.writeHead(code, { "Content-Type": "text/plain; charset=utf-8" });
      res.end(text);
    };
    if (log) console.log(`${new Date().toISOString()} ${name.padEnd(8)} ${req.method} ${url.pathname}`);
    if (!file.startsWith(path.resolve(root) + path.sep) || BLOCKED.some((re) => re.test(rel))) return deny(404, "Not found");
    if (req.method === "OPTIONS") {
      res.writeHead(204, { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS", "Access-Control-Allow-Headers": "Accept, Content-Type" });
      return res.end();
    }
    if (req.method !== "GET" && req.method !== "HEAD") return deny(405, "Method not allowed");
    try {
      const info = await stat(file);
      if (!info.isFile()) return deny(404, "Not found");
      const body = await readFile(file);
      const headers = {
        "Content-Type": TYPES[path.extname(file)] || "application/octet-stream",
        "Content-Length": body.length,
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
      };
      if (isPublicAgentFile(rel)) headers["Access-Control-Allow-Origin"] = "*";
      res.writeHead(200, headers);
      res.end(req.method === "HEAD" ? undefined : body);
    } catch {
      deny(404, "Not found");
    }
  });
}

export async function serveAll({ log = false, host = "127.0.0.1" } = {}) {
  const servers = [];
  for (const site of Object.values(SITES)) {
    const root = path.join(DIST_DIR, site.id);
    await stat(path.join(root, "index.html"));
    const server = createSiteServer(root, { log, name: site.id });
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(site.port, host, resolve);
    });
    servers.push(server);
  }
  return {
    servers,
    close: () => Promise.all(servers.map((s) => new Promise((r) => s.close(r)))),
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  const log = process.argv.includes("--log");
  serveAll({ log }).then(
    () => {
      for (const site of Object.values(SITES)) console.log(`${site.id.padEnd(8)} ${site.base}  (port ${site.port})`);
      console.log(`Open ${SITES.buyer.base} for the demo, ${SITES.buyer.base}check.html to check any agent. Ctrl+C stops.`);
    },
    (error) => {
      console.error(error.code === "ENOENT" ? "Nothing built yet: run npm run build first." : error.message);
      process.exit(1);
    },
  );
}
