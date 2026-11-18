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
  // Even a (rejected-by-parse) signed Content-Type can't override the table.
  const m2 = { ...m, headers: { ...m.headers, "Content-Type": "text/html" } };
  assert.equal(buildResponse("app.js", rel.bodies["app.js"], m2).headers.get("content-type"), "text/javascript; charset=utf-8");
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
  const h = (path, method = "GET", origin = ORIGIN, extra = {}) =>
    handleRequest({ url: origin + path, method, ...extra }, { release, origin: ORIGIN });
  return { h, rel };
}

test("fetch_routing", async () => {
  const { h, rel } = await serving();
  let r = await h("/");
  assert.equal(await r.text(), "<app>");
  assert.equal(r.headers.get("cross-origin-embedder-policy"), "require-corp");
  r = await h("/index.html"); assert.equal(await r.text(), "<boot>");
  r = await h("/sub/x.css?cachebust=1#f"); assert.equal(await r.text(), "css");
  assert.equal(r.headers.get("content-type"), "text/css; charset=utf-8");
  r = await h("/app.js", "HEAD"); assert.equal(r.status, 200); assert.equal(await r.text(), "");

  for (const [p, m] of [["/missing", "GET"], ["/app.js", "POST"], ["/index-app.html/../x", "GET"], ["/%61pp.js", "GET"], ["/manifest.json.bak", "GET"], ["/manifest.json", "POST"]]) {
    r = await h(p, m);
    assert.equal(r.status, 404, p + m);
    assert.equal(r.headers.get("content-security-policy"), HEADERS["Content-Security-Policy"]);
  }
  r = await h("/app.js", "GET", "https://evil.test");
  assert.equal(r.type, "error");
});

test("tunnel_is_404_in_sw", async () => {
  const { h } = await serving();
  const r = await h("/tunnel?host=chat.signal.org&port=443");
  assert.equal(r.status, 404);
  assert.equal(r.headers.get("content-type"), "text/plain; charset=utf-8");
});

test("manifest_served_from_verified_cache_never_navigation", async () => {
  const { h, rel } = await serving();
  let r = await h("/manifest.json", "GET", ORIGIN, { mode: "cors", destination: "" });
  assert.equal(r.status, 200);
  assert.deepEqual(new Uint8Array(await r.arrayBuffer()), rel.manifestBytes);
  assert.equal(r.headers.get("content-type"), "application/json");
  assert.equal(r.headers.get("content-security-policy"), HEADERS["Content-Security-Policy"]);
  r = await h("/manifest.sig", "GET", ORIGIN, { mode: "cors" });
  assert.deepEqual(new Uint8Array(await r.arrayBuffer()), rel.sig);
  for (const p of ["/manifest.json", "/manifest.sig"]) {
    assert.equal((await h(p, "GET", ORIGIN, { mode: "navigate" })).status, 404);
    assert.equal((await h(p, "GET", ORIGIN, { destination: "iframe" })).status, 404);
  }
});

function fakeLocks() {
  let tail = Promise.resolve();
  const l = { calls: 0, request(name, cb) { l.calls++; const p = tail.then(() => cb()); tail = p.catch(() => {}); return p; } };
  return l;
}

test("installs_serialised_through_lock", async () => {
  const { rel, pubB64 } = await setup(1);
  const caches = new FakeCaches(), meta = memoryMeta(), locks = fakeLocks();
  const fetchFn = server(rel);
  const rs = await Promise.all([1, 2, 3].map(() => installRelease({ fetchFn, caches, meta, publicKeyB64: pubB64, locks })));
  assert.deepEqual(rs.map((r) => r.status).sort(), ["installed", "not-upgrade", "not-upgrade"]);
  assert.equal(locks.calls, 3);
  await activateStaged({ caches, meta, hasClients: false, locks });
  assert.equal(locks.calls, 4);
});

test("pinned_version_reinstalled_when_cache_damaged", async () => {
  const { rel, pubB64 } = await setup(2);
  const caches = new FakeCaches(), meta = memoryMeta();
  await installRelease({ fetchFn: server(rel), caches, meta, publicKeyB64: pubB64 });
  const c = await caches.open(RELEASE_CACHE_PREFIX + "2");
  c.m.delete("/app.js"); // half-evicted
  const r = await installRelease({ fetchFn: server(rel), caches, meta, publicKeyB64: pubB64 });
  assert.equal(r.status, "repaired");
  assert.equal(new TextDecoder().decode(c.m.get("/app.js")), "js");
  assert.equal((await installRelease({ fetchFn: server(rel), caches, meta, publicKeyB64: pubB64 })).status, "not-upgrade");
  // wholly evicted cache too
  await caches.delete(RELEASE_CACHE_PREFIX + "2");
  assert.equal((await installRelease({ fetchFn: server(rel), caches, meta, publicKeyB64: pubB64 })).status, "repaired");
});

test("same_version_different_manifest_refused", async () => {
  const { priv, pubB64, rel } = await setup(2);
  const caches = new FakeCaches(), meta = memoryMeta();
  await installRelease({ fetchFn: server(rel), caches, meta, publicKeyB64: pubB64 });
  const alt = await makeRelease(priv, { ...CONTENT, "app.js": "evil" }, 2);
  await assert.rejects(installRelease({ fetchFn: server(alt), caches, meta, publicKeyB64: pubB64 }), /differs/);
});

test("prune_only_older_than_current", async () => {
  const { priv, pubB64, rel } = await setup(1);
  const caches = new FakeCaches(), meta = memoryMeta();
  await installRelease({ fetchFn: server(rel), caches, meta, publicKeyB64: pubB64 });
  await installRelease({ fetchFn: server(await makeRelease(priv, CONTENT, 2)), caches, meta, publicKeyB64: pubB64 });
  await caches.open(RELEASE_CACHE_PREFIX + "9"); // newer than current (e.g. someone else's)
  await caches.open("unrelated");
  await activateStaged({ caches, meta, hasClients: false });
  assert.deepEqual((await caches.keys()).sort(), ["release-2", "release-9", "unrelated"]);
});
