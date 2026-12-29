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
const CONTENT = {
  "index.html": "<boot>", "index-app.html": "<app>", "sw.js": "sw", "app.js": "js", "sub/x.css": "css",
  "manifest.webmanifest": '{"name":"Signal Web"}', "icons/icon-192.png": "png",
};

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

test("install_first_release_fetches_no_cache_and_pins", async () => {
  const { rel, pubB64 } = await setup(4);
  const fetchFn = server(rel), caches = new FakeCaches(), meta = memoryMeta();
  const r = await installRelease({ fetchFn, caches, meta, publicKeyB64: pubB64 });
  assert.equal(r.status, "installed");
  // Revalidated (a 304 lets the browser hand over its cached copy), never taken unchecked.
  for (const [, init] of fetchFn.log) assert.equal(init.cache, "no-cache");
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

test("content_types_cover_the_app_manifest_and_icons", () => {
  assert.equal(contentTypeFor("manifest.webmanifest"), "application/manifest+json");
  assert.equal(contentTypeFor("icons/icon-192.png"), "image/png");
  assert.equal(contentTypeFor("icons/icon-maskable-512.png"), "image/png");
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

test("pwa_files_are_served_with_their_content_types_never_as_documents", async () => {
  const { h, rel } = await serving();
  for (const [p, type, req] of [
    ["manifest.webmanifest", "application/manifest+json", { mode: "cors", destination: "manifest" }],
    ["icons/icon-192.png", "image/png", { mode: "no-cors", destination: "image" }],
  ]) {
    const r = await h("/" + p, "GET", ORIGIN, req);
    assert.equal(r.status, 200, p);
    assert.equal(r.headers.get("content-type"), type, p);
    // The signed file itself, not the app entry a navigation to "/" gets.
    assert.deepEqual(new Uint8Array(await r.arrayBuffer()), rel.bodies[p], p);
    assert.equal(r.headers.get("content-security-policy"), HEADERS["Content-Security-Policy"], p);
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

// ---- signer and channel binding --------------------------------------------

test("manifest_naming_another_signer_key_is_refused_even_if_validly_signed", async () => {
  const { priv, pubB64 } = await setup();
  const other = await newKeypair();
  const forged = await makeRelease(priv, CONTENT, 1, HEADERS, { signer: await sha256Hex(other.pub) });
  await assert.rejects(
    installRelease({ fetchFn: server(forged), caches: new FakeCaches(), meta: memoryMeta(), publicKeyB64: pubB64 }),
    /different signer key/,
  );
});

test("pins_record_channel_and_signer", async () => {
  const { priv, pub, pubB64 } = await newKeypair().then(async (k) => ({ ...k, pubB64: b64(k.pub) }));
  const rel = await makeRelease(priv, CONTENT, 0, HEADERS, { channel: "ci-ephemeral" });
  const meta = memoryMeta();
  await installRelease({ fetchFn: server(rel), caches: new FakeCaches(), meta, publicKeyB64: pubB64 });
  const cur = (await meta.get()).current;
  assert.equal(cur.channel, "ci-ephemeral");
  assert.equal(cur.signer, await sha256Hex(pub));
});

// A browser on a main build (throwaway key K1, version 0) meets...
async function onCiBuild() {
  const k1 = await newKeypair();
  const caches = new FakeCaches(), meta = memoryMeta();
  const rel = await makeRelease(k1.priv, CONTENT, 0, HEADERS, { channel: "ci-ephemeral" });
  await installRelease({ fetchFn: server(rel), caches, meta, publicKeyB64: b64(k1.pub) });
  return { k1, caches, meta };
}

test("main_build_meets_the_next_main_build_refuses_it_and_keeps_running_the_old_one", async () => {
  const { k1, caches, meta } = await onCiBuild();
  // The browser replaced sw.js: the new worker pins the new build's key K2.
  const k2 = await newKeypair();
  const next = await makeRelease(k2.priv, { ...CONTENT, "app.js": "js-next" }, 0, HEADERS, { channel: "ci-ephemeral" });
  await assert.rejects(
    installRelease({ fetchFn: server(next), caches, meta, publicKeyB64: b64(k2.pub) }),
    /another signer than the installed ci-ephemeral build; not installed/,
  );
  // Nothing changed: the pin and the cached old build are intact and still load under K1.
  assert.equal((await meta.get()).staged ?? null, null);
  const old = await loadRelease({ caches, meta, publicKeyB64: b64(k1.pub) });
  assert.equal(old.manifest.channel, "ci-ephemeral");
  // The new worker's key cannot read the old build: a cold start under K2 serves nothing.
  await assert.rejects(loadRelease({ caches, meta, publicKeyB64: b64(k2.pub) }), /signature invalid/);
});

test("main_build_meets_an_owner_release_with_the_same_version_number_refuses_it", async () => {
  const { caches, meta } = await onCiBuild();
  const owner = await newKeypair();
  for (const version of [0, 1, 5]) {
    const rel = await makeRelease(owner.priv, CONTENT, version);
    await assert.rejects(
      installRelease({ fetchFn: server(rel), caches, meta, publicKeyB64: b64(owner.pub) }),
      /release build from another signer than the installed ci-ephemeral build/,
    );
  }
  assert.equal((await meta.get()).current.channel, "ci-ephemeral");
});

test("owner_release_meets_a_main_build_refuses_it_whatever_its_version", async () => {
  const owner = await newKeypair();
  const caches = new FakeCaches(), meta = memoryMeta();
  await installRelease({ fetchFn: server(await makeRelease(owner.priv, CONTENT, 1)), caches, meta, publicKeyB64: b64(owner.pub) });
  const ci = await newKeypair();
  for (const version of [0, 1, 2, 99]) {
    const rel = await makeRelease(ci.priv, CONTENT, version, HEADERS, { channel: "ci-ephemeral" });
    await assert.rejects(
      installRelease({ fetchFn: server(rel), caches, meta, publicKeyB64: b64(ci.pub) }),
      /ci-ephemeral build from another signer than the installed release build/,
    );
  }
  assert.equal((await meta.get()).current.version, 1);
});

test("owner_release_to_a_higher_owner_release_still_upgrades", async () => {
  const owner = await newKeypair();
  const caches = new FakeCaches(), meta = memoryMeta();
  await installRelease({ fetchFn: server(await makeRelease(owner.priv, CONTENT, 1)), caches, meta, publicKeyB64: b64(owner.pub) });
  const r = await installRelease({ fetchFn: server(await makeRelease(owner.priv, { ...CONTENT, "app.js": "v2" }, 2)), caches, meta, publicKeyB64: b64(owner.pub) });
  assert.equal(r.status, "staged");
});

// ---- why an install was refused (what the page may tell the user) -----------

test("signer_mismatch_records_the_refusal_with_the_offered_build", async () => {
  const { k1, caches, meta } = await onCiBuild();
  const k2 = await newKeypair();
  const next = await makeRelease(k2.priv, CONTENT, 0, HEADERS, { channel: "ci-ephemeral" });
  assert.equal((await meta.get()).refusal ?? null, null);
  await assert.rejects(installRelease({ fetchFn: server(next), caches, meta, publicKeyB64: b64(k2.pub) }), /not installed/);
  assert.deepEqual((await meta.get()).refusal, { channel: "ci-ephemeral", signer: await sha256Hex(k2.pub) });
  // The pins are untouched by recording it.
  assert.equal((await meta.get()).current.signer, await sha256Hex(k1.pub));
});

test("a_later_install_failure_that_is_not_a_mismatch_clears_the_refusal", async () => {
  const { caches, meta } = await onCiBuild();
  const k2 = await newKeypair();
  const next = await makeRelease(k2.priv, CONTENT, 0, HEADERS, { channel: "ci-ephemeral" });
  await assert.rejects(installRelease({ fetchFn: server(next), caches, meta, publicKeyB64: b64(k2.pub) }));
  assert.ok((await meta.get()).refusal);
  // Now the network fails: this refusal is not a signer mismatch and must not be reported as one.
  const down = async () => { throw new Error("network down"); };
  await assert.rejects(installRelease({ fetchFn: down, caches, meta, publicKeyB64: b64(k2.pub) }), /network down/);
  assert.equal((await meta.get()).refusal ?? null, null);
});

test("a_quota_error_while_filling_the_cache_is_not_a_mismatch", async () => {
  const k = await newKeypair();
  const meta = memoryMeta();
  const rel = await makeRelease(k.priv, CONTENT, 1);
  const caches = new FakeCaches();
  const realOpen = caches.open.bind(caches);
  caches.open = async (n) => {
    const c = await realOpen(n);
    c.put = async () => { throw new DOMException("quota", "QuotaExceededError"); };
    return c;
  };
  await assert.rejects(installRelease({ fetchFn: server(rel), caches, meta, publicKeyB64: b64(k.pub) }), /quota/);
  assert.equal((await meta.get()).refusal ?? null, null);
});

test("a_matching_install_clears_an_old_refusal", async () => {
  const { k1, caches, meta } = await onCiBuild();
  await meta.set({ ...(await meta.get()), refusal: { channel: "release", signer: "cd".repeat(32) } });
  const same = await makeRelease(k1.priv, CONTENT, 0, HEADERS, { channel: "ci-ephemeral" });
  await installRelease({ fetchFn: server(same), caches, meta, publicKeyB64: b64(k1.pub) });
  assert.equal((await meta.get()).refusal ?? null, null);
});

// ---- after "Load new build" cleared the install (ui/src/install-reset.ts) -------------
// clearInstall releases INSTALL_LOCK before the installer page's navigation takes effect. An
// update check that gets the lock in that window must leave nothing the installer trips on. Only
// the old worker's can (the registration is gone, so no new install job runs), and it pins the
// old key, so it cannot install the offered build.

/** A meta store whose writes are counted (the install was just cleared: it starts empty). */
function countedMeta() {
  const m = memoryMeta();
  m.writes = 0;
  const set = m.set;
  m.set = async (s) => { m.writes++; return set(s); };
  return m;
}

test("after_a_reset_the_old_workers_update_check_writes_no_cache_and_no_pin", async () => {
  // The old worker (key K1) is still running; the server offers the new build (key K2).
  const k1 = await newKeypair();
  const k2 = await newKeypair();
  const next = await makeRelease(k2.priv, CONTENT, 0, HEADERS, { channel: "ci-ephemeral" });
  const caches = new FakeCaches(), meta = countedMeta();
  await assert.rejects(installRelease({ fetchFn: server(next), caches, meta, publicKeyB64: b64(k1.pub) }), /signature invalid/);
  assert.deepEqual(await caches.keys(), [], "no release cache");
  assert.equal(meta.writes, 0, "no pin and no refusal recorded");
  // The installer's worker (K2) then installs as on a fresh browser.
  const r = await installRelease({ fetchFn: server(next), caches, meta, publicKeyB64: b64(k2.pub) });
  assert.equal(r.status, "installed");
  assert.equal((await loadRelease({ caches, meta, publicKeyB64: b64(k2.pub) })).manifest.signer, await sha256Hex(k2.pub));
});

test("the_installer_copes_with_a_leftover_install_of_the_offered_build", async () => {
  const k2 = await newKeypair();
  const next = await makeRelease(k2.priv, CONTENT, 0, HEADERS, { channel: "ci-ephemeral" });
  // The installer is robust against every leftover shape installRelease can produce (none of
  // these can arise from the window above; they pin that the installer does not depend on it).
  // A complete pin and cache of the offered build:
  {
    const caches = new FakeCaches(), meta = memoryMeta();
    await installRelease({ fetchFn: server(next), caches, meta, publicKeyB64: b64(k2.pub) });
    const again = await installRelease({ fetchFn: server(next), caches, meta, publicKeyB64: b64(k2.pub) });
    assert.equal(again.status, "not-upgrade");
    assert.equal((await meta.get()).refusal ?? null, null);
    await loadRelease({ caches, meta, publicKeyB64: b64(k2.pub) });
  }
  // A damaged leftover cache of the same pin is repaired.
  {
    const caches = new FakeCaches(), meta = memoryMeta();
    await installRelease({ fetchFn: server(next), caches, meta, publicKeyB64: b64(k2.pub) });
    (await caches.open(RELEASE_CACHE_PREFIX + "0")).m.delete("/app.js");
    const again = await installRelease({ fetchFn: server(next), caches, meta, publicKeyB64: b64(k2.pub) });
    assert.equal(again.status, "repaired");
    await loadRelease({ caches, meta, publicKeyB64: b64(k2.pub) });
  }
  // A partial cache without a pin (an install cut off before it pinned) is refilled.
  {
    const caches = new FakeCaches(), meta = memoryMeta();
    (await caches.open(RELEASE_CACHE_PREFIX + "0")).m.set("/app.js", new TextEncoder().encode("half"));
    const r = await installRelease({ fetchFn: server(next), caches, meta, publicKeyB64: b64(k2.pub) });
    assert.equal(r.status, "installed");
    await loadRelease({ caches, meta, publicKeyB64: b64(k2.pub) });
  }
});

// ---- install progress (startup-speed Task 2) ------------------------------------------

/** A response like the relay's: Content-Length, and for an encoded body X-Decoded-Length. */
function sized(bytes, { encoded = false, length = bytes.byteLength, decoded = bytes.byteLength } = {}) {
  const headers = { "Content-Length": String(length) };
  if (encoded) {
    headers["Content-Encoding"] = "br";
    headers["X-Decoded-Length"] = String(decoded);
  }
  // Two chunks, so progress is seen mid-file.
  const half = Math.floor(bytes.byteLength / 2);
  const body = new ReadableStream({
    start(c) { c.enqueue(bytes.slice(0, half)); c.enqueue(bytes.slice(half)); c.close(); },
  });
  return new Response(body, { headers });
}

function sizedServer(rel, opts = {}) {
  return async (url) => {
    const p = new URL(url, ORIGIN).pathname;
    if (p === "/manifest.json") return new Response(rel.manifestBytes);
    if (p === "/manifest.sig") return new Response(rel.sig);
    const k = p.slice(1);
    if (k in rel.bodies) return sized(rel.bodies[k], typeof opts === "function" ? opts(k) : opts);
    return new Response("nope", { status: 404 });
  };
}

const allBytes = (rel) => Object.values(rel.bodies).reduce((n, b) => n + b.byteLength, 0);

test("install_progress_counts_decoded_bytes_of_the_known_sizes", async () => {
  const { rel, pubB64 } = await setup(1);
  const seen = [];
  const r = await installRelease({
    fetchFn: sizedServer(rel, (k) => ({ encoded: k === "app.js" })), caches: new FakeCaches(), meta: memoryMeta(),
    publicKeyB64: pubB64, onProgress: (p) => seen.push(p),
  });
  assert.equal(r.status, "installed");
  const total = allBytes(rel);
  const last = seen.at(-1);
  assert.deepEqual(last, { received: total, total, done: true });
  // Only numbers and a flag: no path, URL or hash ever reaches a progress report.
  for (const p of seen) assert.deepEqual(Object.keys(p).sort(), ["done", "received", "total"]);
  // Determinate once every file's size is known; never more than the total, never backwards.
  const known = seen.filter((p) => p.total !== null);
  assert.ok(known.length > 1, "progress reported while the files arrive");
  for (let i = 1; i < known.length; i++) assert.ok(known[i].received >= known[i - 1].received);
  for (const p of known) assert.ok(p.received <= p.total);
  assert.ok(known.some((p) => p.received > 0 && p.received < total), "mid-download progress");
});

test("install_progress_without_a_known_size_is_indeterminate", async () => {
  const { rel, pubB64 } = await setup(1);
  const seen = [];
  // An encoded body without X-Decoded-Length: its Content-Length counts encoded bytes, not these.
  const fetchFn = async (url) => {
    const p = new URL(url, ORIGIN).pathname;
    const res = await sizedServer(rel)(url);
    if (p !== "/app.js") return res;
    return new Response(rel.bodies["app.js"], { headers: { "Content-Encoding": "gzip", "Content-Length": "1" } });
  };
  await installRelease({ fetchFn, caches: new FakeCaches(), meta: memoryMeta(), publicKeyB64: pubB64, onProgress: (p) => seen.push(p) });
  assert.ok(seen.length > 0);
  for (const p of seen) assert.equal(p.total, null);
  assert.equal(seen.at(-1).received, allBytes(rel));
});

test("install_progress_never_changes_what_is_verified_or_cached", async () => {
  const { rel, pubB64 } = await setup(1);
  // A lying size (too small, too large, garbage) and a throwing progress callback: the
  // install still hashes every full file, and a tampered file is still refused.
  for (const opts of [{ length: 1 }, { length: 10 ** 9 }, { encoded: true, decoded: 2 }]) {
    const caches = new FakeCaches(), meta = memoryMeta();
    const r = await installRelease({
      fetchFn: sizedServer(rel, opts), caches, meta, publicKeyB64: pubB64, onProgress: () => { throw new Error("ui gone"); },
    });
    assert.equal(r.status, "installed");
    const cache = await caches.open(RELEASE_CACHE_PREFIX + "1");
    for (const [k, b] of Object.entries(rel.bodies)) {
      assert.deepEqual(new Uint8Array(await (await cache.match("/" + k)).arrayBuffer()), b, k);
    }
  }
  const tampered = async (url) => (new URL(url, ORIGIN).pathname === "/app.js"
    ? sized(new TextEncoder().encode("tampered")) : sizedServer(rel)(url));
  const caches = new FakeCaches(), seen = [];
  await assert.rejects(installRelease({
    fetchFn: tampered, caches, meta: memoryMeta(), publicKeyB64: pubB64, onProgress: (p) => seen.push(p),
  }), /hash/);
  assert.deepEqual(await caches.keys(), [], "partial cache deleted");
  for (const p of seen) assert.ok(p.total === null || p.received <= p.total);
});

test("a_raw_304_is_refused_not_cached", async () => {
  // fetch() with cache "no-cache" turns the server's 304 into the cached 200 itself; a 304
  // that reaches the service worker (no body) is a failed fetch: nothing is staged or pinned.
  const { rel, pubB64 } = await setup(2);
  const fetchFn = server(rel, { overrides: { "/app.js": new Response(null, { status: 304 }) } });
  const caches = new FakeCaches(), meta = memoryMeta();
  await assert.rejects(installRelease({ fetchFn, caches, meta, publicKeyB64: pubB64 }), /304/);
  assert.equal((await meta.get())?.current ?? null, null);
  assert.deepEqual(await caches.keys(), []);
});
