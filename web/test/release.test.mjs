// SPDX-License-Identifier: AGPL-3.0-only
import test from "node:test";
import assert from "node:assert/strict";
import {
  installRelease, activateStaged, loadRelease, handleRequest, buildResponse, contentTypeFor,
  memoryMeta, RELEASE_CACHE_PREFIX,
} from "../release.mjs";
import { PLACEHOLDER_KEY, parseManifest } from "../verify.mjs";
import { newKeypair, makeRelease, b64, HEADERS, sha256Hex } from "./helpers.mjs";

const ORIGIN = "https://app.test";

class FakeCache {
  constructor() { this.m = new Map(); }
  async put(url, res) { this.m.set(new URL(url, ORIGIN).pathname, new Uint8Array(await res.arrayBuffer())); }
  async match(url) {
    const b = this.m.get(new URL(url, ORIGIN).pathname);
    return b ? new Response(b) : undefined;
  }
}
class FakeCaches {
  constructor() { this.c = new Map(); }
  async open(n) { if (!this.c.has(n)) this.c.set(n, new FakeCache()); return this.c.get(n); }
  async keys() { return [...this.c.keys()]; }
  async delete(n) { return this.c.delete(n); }
}
function server(rel, { overrides = {} } = {}) {
  const log = [];
  const fn = async (url, init) => {
    log.push([String(url), init]);
    const p = new URL(url, ORIGIN).pathname;
    if (p in overrides) return overrides[p];
    if (p === "/manifest.json") return new Response(rel.manifestBytes);
    if (p === "/manifest.sig") return new Response(rel.sig);
    const k = p.slice(1);
    if (k in rel.bodies) return new Response(rel.bodies[k]);
    return new Response("nope", { status: 404 });
  };
  fn.log = log;
  return fn;
}
const CONTENT = { "index.html": "<boot>", "index-app.html": "<app>", "sw.js": "sw", "app.js": "js", "sub/x.css": "css" };

async function setup(version = 1) {
  const { priv, pub } = await newKeypair();
  const rel = await makeRelease(priv, CONTENT, version);
  return { priv, pub, pubB64: b64(pub), rel };
}

test("placeholder_key_refuses_install", async () => {
  const { rel } = await setup();
  const fetchFn = server(rel);
  const caches = new FakeCaches();
  await assert.rejects(
    installRelease({ fetchFn, caches, meta: memoryMeta(), publicKeyB64: PLACEHOLDER_KEY }),
    /not configured/,
  );
  assert.equal(fetchFn.log.length, 0, "must not even fetch");
  assert.equal((await caches.keys()).length, 0);
});

test("install_first_release_fetches_no_store_and_pins", async () => {
  const { rel, pubB64 } = await setup(4);
  const fetchFn = server(rel), caches = new FakeCaches(), meta = memoryMeta();
  const r = await installRelease({ fetchFn, caches, meta, publicKeyB64: pubB64 });
  assert.equal(r.status, "installed");
  for (const [, init] of fetchFn.log) assert.equal(init.cache, "no-store");
  assert.equal(fetchFn.log.length, 2 + Object.keys(CONTENT).length);
  const st = await meta.get();
  assert.equal(st.current.version, 4);
  assert.equal(st.current.manifestSha256, await sha256Hex(rel.manifestBytes));
  assert.equal(st.staged ?? null, null);
  assert.deepEqual(await caches.keys(), [RELEASE_CACHE_PREFIX + "4"]);
  const rl = await loadRelease({ caches, meta, publicKeyB64: pubB64 });
  assert.equal(rl.manifest.version, 4);
});

test("install_rejects_bad_signature_and_bad_file_hash_and_cleans_up", async () => {
  const { rel, pubB64 } = await setup(1);
  const other = await newKeypair();
  const badSig = { ...rel, sig: await (await import("./helpers.mjs")).sign(other.priv, rel.manifestBytes) };
  let caches = new FakeCaches(), meta = memoryMeta();
  await assert.rejects(installRelease({ fetchFn: server(badSig), caches, meta, publicKeyB64: pubB64 }), /signature/);
  assert.equal((await caches.keys()).length, 0);

  caches = new FakeCaches();
  const fetchFn = server(rel, { overrides: { "/app.js": new Response("tampered") } });
  await assert.rejects(installRelease({ fetchFn, caches, meta, publicKeyB64: pubB64 }), /hash/);
  assert.deepEqual(await caches.keys(), [], "partial cache deleted");
  assert.equal((await meta.get()).current ?? null, null);

  const notOk = server(rel, { overrides: { "/app.js": new Response("x", { status: 500 }) } });
  await assert.rejects(installRelease({ fetchFn: notOk, caches, meta, publicKeyB64: pubB64 }));
});

test("update_is_staged_then_activated_only_when_no_clients", async () => {
  const { priv, pubB64, rel } = await setup(1);
  const caches = new FakeCaches(), meta = memoryMeta();
  await installRelease({ fetchFn: server(rel), caches, meta, publicKeyB64: pubB64 });
  const rel2 = await makeRelease(priv, { ...CONTENT, "app.js": "js2" }, 2);
  const r = await installRelease({ fetchFn: server(rel2), caches, meta, publicKeyB64: pubB64 });
  assert.equal(r.status, "staged");
  let st = await meta.get();
  assert.equal(st.current.version, 1);
  assert.equal(st.staged.version, 2);
  // running app still served from v1
  let rl = await loadRelease({ caches, meta, publicKeyB64: pubB64 });
  assert.equal(rl.manifest.version, 1);
  // open clients: no activation
  assert.equal(await activateStaged({ caches, meta, hasClients: true }), false);
  assert.equal((await meta.get()).current.version, 1);
  // cold start
  assert.equal(await activateStaged({ caches, meta, hasClients: false }), true);
  st = await meta.get();
  assert.equal(st.current.version, 2);
  assert.equal(st.staged ?? null, null);
  assert.deepEqual(await caches.keys(), [RELEASE_CACHE_PREFIX + "2"]);
  rl = await loadRelease({ caches, meta, publicKeyB64: pubB64 });
  assert.equal(rl.manifest.version, 2);
});

test("install_refuses_downgrade_replay_and_older_than_staged", async () => {
  const { priv, pubB64 } = await setup(1);
  const caches = new FakeCaches(), meta = memoryMeta();
  const v3 = await makeRelease(priv, CONTENT, 3);
  await installRelease({ fetchFn: server(v3), caches, meta, publicKeyB64: pubB64 });
  for (const v of [3, 2]) {
    const r = await installRelease({ fetchFn: server(await makeRelease(priv, CONTENT, v)), caches, meta, publicKeyB64: pubB64 });
    assert.equal(r.status, "not-upgrade");
  }
  await installRelease({ fetchFn: server(await makeRelease(priv, CONTENT, 5)), caches, meta, publicKeyB64: pubB64 });
  const r = await installRelease({ fetchFn: server(await makeRelease(priv, CONTENT, 4)), caches, meta, publicKeyB64: pubB64 });
  assert.equal(r.status, "not-upgrade");
  assert.equal((await meta.get()).staged.version, 5);
});

test("loadRelease_rejects_tampered_cached_manifest", async () => {
  const { rel, pubB64 } = await setup(1);
  const caches = new FakeCaches(), meta = memoryMeta();
  await installRelease({ fetchFn: server(rel), caches, meta, publicKeyB64: pubB64 });
  const c = await caches.open(RELEASE_CACHE_PREFIX + "1");
  c.m.set("/manifest.json", new Uint8Array(new TextEncoder().encode('{"files":{},"headers":{},"version":1}')));
  await assert.rejects(loadRelease({ caches, meta, publicKeyB64: pubB64 }));
});

test("responses_carry_signed_headers_only", async () => {
  const { rel } = await setup(1);
  const m = parseManifest(rel.manifestBytes);
  const res = buildResponse("app.js", rel.bodies["app.js"], m);
  const got = Object.fromEntries([...res.headers.entries()]);
  const want = Object.fromEntries(Object.entries(HEADERS).map(([k, v]) => [k.toLowerCase(), v]));
  want["content-type"] = "text/javascript; charset=utf-8";
  assert.deepEqual(got, want);
  assert.equal(res.status, 200);
  assert.equal(await res.text(), "js");
  // A signed Content-Type wins over the table; nothing else is ever added.
  const m2 = { ...m, headers: { ...m.headers, "Content-Type": "text/plain" } };
  assert.equal(buildResponse("app.js", rel.bodies["app.js"], m2).headers.get("content-type"), "text/plain");
  // Server-supplied headers (none in API) can't leak: unknown ext gets octet-stream
  assert.equal(contentTypeFor("foo.unknown"), "application/octet-stream");
  assert.equal(contentTypeFor("a.wasm"), "application/wasm");
  assert.equal(contentTypeFor("index.html"), "text/html; charset=utf-8");
});

async function serving() {
  const { rel, pubB64 } = await setup(1);
  const caches = new FakeCaches(), meta = memoryMeta();
  await installRelease({ fetchFn: server(rel), caches, meta, publicKeyB64: pubB64 });
  const release = await loadRelease({ caches, meta, publicKeyB64: pubB64 });
  const net = [];
  const fetchFn = async (u, i) => { net.push([String(u), i]); return new Response("net"); };
  const req = (path, method = "GET", origin = ORIGIN) => ({ url: origin + path, method });
  const h = (path, method, origin) => handleRequest(req(path, method, origin), { release, origin: ORIGIN, fetchFn });
  return { h, net, release };
}

test("fetch_routing", async () => {
  const { h, net } = await serving();
  let r = await h("/");
  assert.equal(await r.text(), "<app>");
  assert.equal(r.headers.get("cross-origin-embedder-policy"), "require-corp");
  r = await h("/index.html"); assert.equal(await r.text(), "<boot>");
  r = await h("/sub/x.css?cachebust=1#f"); assert.equal(await r.text(), "css");
  assert.equal(r.headers.get("content-type"), "text/css; charset=utf-8");
  r = await h("/app.js", "HEAD"); assert.equal(r.status, 200); assert.equal(await r.text(), "");

  for (const [p, m] of [["/missing", "GET"], ["/app.js", "POST"], ["/index-app.html/../x", "GET"], ["/%61pp.js", "GET"], ["/manifest.json.bak", "GET"]]) {
    r = await h(p, m);
    assert.equal(r.status, 404, p + m);
    assert.equal(r.headers.get("content-security-policy"), HEADERS["Content-Security-Policy"]);
  }
  assert.equal(net.length, 0);

  r = await h("/manifest.json");
  assert.equal(await r.text(), "net");
  assert.equal(net[0][0], ORIGIN + "/manifest.json");
  assert.equal(net[0][1].cache, "no-store");
  await h("/manifest.sig");
  assert.equal(net.length, 2);

  assert.equal(await h("/tunnel?host=chat.signal.org&port=443"), null);
  assert.equal(net.length, 2);

  r = await h("/app.js", "GET", "https://evil.test");
  assert.equal(r.type, "error");
  assert.equal(net.length, 2);
});
