// SPDX-License-Identifier: AGPL-3.0-only
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { buildSw } from "../build-sw.mjs";
import { memoryMeta } from "../release.mjs";
import { newKeypair, makeRelease, b64, HEADERS } from "./helpers.mjs";

const ORIGIN = "https://app.test";
const CONTENT = { "index.html": "<boot>", "index-app.html": "<app>", "sw.js": "sw", "app.js": "js" };

test("built_sw_is_one_self_contained_script", () => {
  const code = buildSw();
  assert.doesNotThrow(() => new vm.Script(code), "must parse as a classic script (no import/export)");
  assert.ok(!/\bimport\s*\(/.test(code), "no dynamic import");
  assert.ok(!/\bimportScripts\b/.test(code));
  assert.ok(code.includes('const RELEASE_PUBLIC_KEY_B64 = "__RELEASE_PUBLIC_KEY__";'));
});

test("committed_web_sw_js_is_fresh_build_output", () => {
  const committed = readFileSync(new URL("../sw.js", import.meta.url), "utf8");
  assert.equal(committed, buildSw(), "run: node web/build-sw.mjs");
});

class FakeCache {
  constructor() { this.m = new Map(); }
  async put(url, res) { this.m.set(new URL(url, ORIGIN).pathname, new Uint8Array(await res.arrayBuffer())); }
  async match(url) { const b = this.m.get(new URL(url, ORIGIN).pathname); return b ? new Response(b) : undefined; }
}
class FakeCaches {
  constructor() { this.c = new Map(); }
  async open(n) { if (!this.c.has(n)) this.c.set(n, new FakeCache()); return this.c.get(n); }
  async keys() { return [...this.c.keys()]; }
  async delete(n) { return this.c.delete(n); }
}

async function boot(keyB64, meta = memoryMeta(), { clients = [] } = {}) {
  const { priv, pub } = await newKeypair();
  const rel = await makeRelease(priv, CONTENT, 1);
  const handlers = {};
  const net = [];
  const fetchFn = async (url) => {
    const p = new URL(url, ORIGIN).pathname;
    net.push(p);
    if (p === "/manifest.json") return new Response(rel.manifestBytes);
    if (p === "/manifest.sig") return new Response(rel.sig);
    return p.slice(1) in rel.bodies ? new Response(rel.bodies[p.slice(1)]) : new Response("", { status: 404 });
  };
  const self = {
    location: { origin: ORIGIN },
    addEventListener: (t, f) => { handlers[t] = f; },
    skipWaiting: async () => {},
    clients: { matchAll: async () => clients, claim: async () => {} },
  };
  const ctx = vm.createContext({
    self, caches: new FakeCaches(), fetch: fetchFn, crypto: webcrypto, console,
    TextEncoder, TextDecoder, Response, Headers, URL, atob, structuredClone,
    Uint8Array, ArrayBuffer, Promise, setInterval: () => 0, __SW_TEST_META__: meta,
  });
  const code = buildSw().replace(
    'const RELEASE_PUBLIC_KEY_B64 = "__RELEASE_PUBLIC_KEY__";',
    `const RELEASE_PUBLIC_KEY_B64 = ${JSON.stringify(keyB64 ?? b64(pub))};`,
  );
  vm.runInContext(code, ctx);
  const run = async (type, ev) => {
    const waits = [];
    const e = { waitUntil: (p) => waits.push(p), ...ev };
    handlers[type](e);
    await Promise.all(waits);
    return e;
  };
  return { handlers, run, rel, net };
}

test("built_sw_installs_and_serves_signed_headers_only", async () => {
  const { run } = await boot();
  await run("install", {});
  const doFetch = async (path, extra = {}) => {
    let p;
    await run("fetch", { request: { url: ORIGIN + path, method: "GET", ...extra }, respondWith: (x) => { p = x; } });
    return p;
  };
  const r = await doFetch("/");
  assert.equal(await r.text(), "<app>");
  assert.equal(r.headers.get("content-security-policy"), HEADERS["Content-Security-Policy"]);
  assert.equal((await doFetch("/tunnel")).status, 404);
  assert.equal((await doFetch("/manifest.json", { mode: "navigate" })).status, 404);
  assert.equal((await doFetch("/manifest.json", { mode: "cors" })).status, 200);
  assert.equal((await doFetch("/app.js", {})).headers.get("content-type"), "text/javascript; charset=utf-8");
});

test("built_sw_placeholder_key_refuses_install", async () => {
  const { run, net } = await boot("__RELEASE_PUBLIC_KEY__");
  await assert.rejects(run("install", {}), /not configured/);
  assert.equal(net.length, 0);
});

test("built_sw_answers_get_manifests", async () => {
  const { run, rel } = await boot();
  await run("install", {});
  let msg;
  await run("message", { data: { type: "get-manifests" }, ports: [{ postMessage: (m) => { msg = m; } }] });
  assert.deepEqual(new Uint8Array(msg.current), rel.manifestBytes);
  assert.equal(msg.staged, null);
});

test("built_sw_reports_the_recorded_refusal_with_the_manifests", async () => {
  const meta = memoryMeta();
  const { run } = await boot(undefined, meta);
  await run("install", {});
  const ask = async () => {
    let msg;
    await run("message", { data: { type: "get-manifests" }, ports: [{ postMessage: (m) => { msg = m; } }] });
    return msg;
  };
  assert.equal((await ask()).refusal, null);
  const refusal = { channel: "release", signer: "ab".repeat(32) };
  await meta.set({ ...(await meta.get()), refusal });
  assert.deepEqual((await ask()).refusal, refusal);
});

test("built_sw_posts_install_progress_to_open_pages_numbers_only", async () => {
  const posted = [];
  const { run, rel } = await boot(undefined, memoryMeta(), { clients: [{ postMessage: (m) => posted.push(m) }] });
  await run("install", {});
  await new Promise((r) => setTimeout(r, 0));
  assert.ok(posted.length >= 1, "progress posted");
  for (const m of posted) {
    assert.deepEqual(Object.keys(m).sort(), ["received", "total", "type"]);
    assert.equal(m.type, "install-progress");
    assert.ok(Number.isSafeInteger(m.received) && m.received >= 0);
    assert.ok(m.total === null || Number.isSafeInteger(m.total));
  }
  const all = Object.values(rel.bodies).reduce((n, b) => n + b.byteLength, 0);
  assert.equal(posted.at(-1).received, all, "the last report is the whole download");
});
