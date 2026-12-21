import { test } from "node:test";
import assert from "node:assert/strict";
import { discoverCardUrls } from "../src/verify-peer.js";

const none = async () => new Response("not found", { status: 404 });

test("a sub-path site is also looked up next to its manifest, before the host root", async () => {
  const urls = await discoverCardUrls({ host: "user.github.io", siteBase: "https://user.github.io/project/", fetchImpl: none });
  assert.deepEqual(urls, [
    "https://user.github.io/project/.well-known/pq-agent-card.json",
    "https://user.github.io/.well-known/pq-agent-card.json",
  ]);
});

test("a root site keeps one well-known location", async () => {
  const urls = await discoverCardUrls({ host: "shop.example", siteBase: "https://shop.example/", fetchImpl: none });
  assert.deepEqual(urls, ["https://shop.example/.well-known/pq-agent-card.json"]);
});
