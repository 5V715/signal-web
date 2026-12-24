// SPDX-License-Identifier: AGPL-3.0-only
// Release install / activation / request serving. Dependencies (fetch, caches,
// meta store) are injected so everything is unit-testable without a browser.
import {
  decodePublicKey, verifyManifest, parseManifest, checkFile, isUpgrade, sha256Hex,
} from "./verify.mjs";

/** The manifest must name the very key this service worker pins (signed fingerprint). */
async function checkSigner(manifest, pubKey) {
  if (manifest.signer !== (await sha256Hex(pubKey))) throw new Error("manifest names a different signer key");
}

export const RELEASE_CACHE_PREFIX = "release-";
export const APP_ENTRY = "index-app.html";
const MANIFEST_PATH = "/manifest.json";
const SIG_PATH = "/manifest.sig";

const CONTENT_TYPES = {
  html: "text/html; charset=utf-8",
  js: "text/javascript; charset=utf-8",
  mjs: "text/javascript; charset=utf-8",
  css: "text/css; charset=utf-8",
  json: "application/json",
  webmanifest: "application/manifest+json",
  wasm: "application/wasm",
  svg: "image/svg+xml",
  png: "image/png",
  ico: "image/x-icon",
  txt: "text/plain; charset=utf-8",
  map: "application/json",
  woff2: "font/woff2",
};

export function contentTypeFor(path) {
  const ext = path.includes(".") ? path.slice(path.lastIndexOf(".") + 1).toLowerCase() : "";
  return Object.hasOwn(CONTENT_TYPES, ext) ? CONTENT_TYPES[ext] : "application/octet-stream";
}

/**
 * Build a response whose headers are exactly the signed manifest headers plus
 * a Content-Type from the fixed table.
 */
export function buildResponse(path, bytes, manifest, { status = 200, head = false } = {}) {
  const headers = new Headers();
  for (const [k, v] of Object.entries(manifest.headers)) headers.set(k, v);
  headers.set("Content-Type", contentTypeFor(path)); // fixed table; manifests may not sign one
  return new Response(head ? null : bytes, { status, headers });
}

function notFound(manifest, head) {
  return buildResponse("x.txt", new TextEncoder().encode("Not found"), manifest, { status: 404, head });
}

// ---- meta store ---------------------------------------------------------

export function memoryMeta() {
  let state = { current: null, staged: null };
  return { get: async () => structuredClone(state), set: async (s) => { state = structuredClone(s); } };
}

/** IndexedDB-backed store (database `sw-meta`). */
export function idbMeta(idb = globalThis.indexedDB) {
  const open = () => new Promise((res, rej) => {
    const r = idb.open("sw-meta", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("kv");
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
  const run = async (mode, fn) => {
    const db = await open();
    try {
      return await new Promise((res, rej) => {
        const tx = db.transaction("kv", mode);
        const req = fn(tx.objectStore("kv"));
        tx.oncomplete = () => res(req.result);
        tx.onerror = tx.onabort = () => rej(tx.error);
      });
    } finally {
      db.close();
    }
  };
  return {
    get: async () => (await run("readonly", (s) => s.get("state"))) ?? { current: null, staged: null },
    set: (state) => run("readwrite", (s) => s.put(state, "state")),
  };
}

// ---- install / activate -------------------------------------------------

export const INSTALL_LOCK = "signal-web-sw-install";
let fallbackChain = Promise.resolve();

/** Serialise install/activate across SW instances (Web Lock), else in-process. */
export function withLock(locks, fn) {
  if (locks && typeof locks.request === "function") return locks.request(INSTALL_LOCK, fn);
  const p = fallbackChain.then(fn, fn);
  fallbackChain = p.catch(() => {});
  return p;
}

const versionOf = (name) => (name.startsWith(RELEASE_CACHE_PREFIX) && /^\d+$/.test(name.slice(RELEASE_CACHE_PREFIX.length))
  ? Number(name.slice(RELEASE_CACHE_PREFIX.length)) : null);

/**
 * GET `url` revalidated against the HTTP cache (`no-cache`): a file the relay answers with
 * 304 (its ETag matched) comes as the browser's cached 200, so an update downloads only what
 * changed. The bytes are hashed against the signed manifest all the same. A 304 that reaches
 * here itself (no body) is not ok and fails like any other status.
 */
async function fetchOk(fetchFn, url, progress = null) {
  const res = await fetchFn(url, { cache: "no-cache" });
  if (!res.ok) throw new Error(`fetch ${url} failed: ${res.status}`);
  if (!progress) return new Uint8Array(await res.arrayBuffer());
  progress.start(declaredSize(res.headers));
  const reader = res.body?.getReader?.();
  if (!reader) {
    const bytes = new Uint8Array(await res.arrayBuffer());
    progress.bytes(bytes.byteLength);
    return bytes;
  }
  // The same bytes as arrayBuffer(), read in chunks only to count them: the caller hashes
  // the whole file before anything is cached, exactly as without progress.
  const chunks = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
    chunks.push(chunk);
    n += chunk.byteLength;
    progress.bytes(chunk.byteLength);
  }
  // Each chunk is released as soon as it is copied, so the copies do not all stay alive
  // beside the result (never sized from a header: n is what actually arrived).
  const out = new Uint8Array(n);
  let at = 0;
  for (let i = 0; i < chunks.length; i++) {
    out.set(chunks[i], at);
    at += chunks[i].byteLength;
    chunks[i] = null;
  }
  return out;
}

const SIZE = /^(0|[1-9][0-9]{0,15})$/;

/**
 * The decoded size a response announces, or null: Content-Length for an unencoded body,
 * the relay's X-Decoded-Length for an encoded one (Content-Length then counts encoded
 * bytes, the body stream decoded ones). Unsigned and display-only: it sizes the progress
 * bar and nothing else.
 */
export function declaredSize(headers) {
  const coding = (headers.get("content-encoding") ?? "").trim().toLowerCase();
  const raw = (coding === "" || coding === "identity" ? headers.get("content-length") : headers.get("x-decoded-length")) ?? "";
  const v = raw.trim();
  return SIZE.test(v) && Number.isSafeInteger(Number(v)) ? Number(v) : null;
}

/**
 * Download progress of one install over `count` files, reported to `onProgress` as
 * {received, total, done}: decoded bytes so far, and their sum of announced sizes once
 * every file has announced one (else null: indeterminate). Numbers only, never a path. A
 * callback that throws is ignored: progress never changes what is fetched, verified or
 * cached. Null without a callback.
 */
function installProgress(count, onProgress) {
  if (typeof onProgress !== "function") return null;
  let started = 0;
  let received = 0;
  let total = 0;
  let unknown = false;
  const emit = (done) => {
    const known = !unknown && started === count;
    try {
      onProgress({ received: known ? Math.min(received, total) : received, total: known ? total : null, done });
    } catch { /* the page's progress is best effort */ }
  };
  return {
    start(size) {
      started++;
      if (size === null) unknown = true;
      else total += size;
      emit(false);
    },
    bytes(n) {
      received += n;
      emit(false);
    },
    done() { emit(true); },
  };
}

async function cacheHealthy(cache, manifest, manifestBytes) {
  try {
    const m = await cache.match(MANIFEST_PATH);
    if (!m || (await sha256Hex(new Uint8Array(await m.arrayBuffer()))) !== (await sha256Hex(manifestBytes))) return false;
    if (!(await cache.match(SIG_PATH))) return false;
    for (const path of Object.keys(manifest.files)) {
      const hit = await cache.match("/" + path);
      if (!hit || !(await checkFile(path, new Uint8Array(await hit.arrayBuffer()), manifest))) return false;
    }
    return true;
  } catch {
    return false;
  }
}

async function fill(cache, fetchFn, manifest, manifestBytes, sig, onProgress) {
  const paths = Object.keys(manifest.files);
  const progress = installProgress(paths.length, onProgress);
  await Promise.all(
    paths.map(async (path) => {
      const bytes = await fetchOk(fetchFn, "/" + path, progress);
      if (!(await checkFile(path, bytes, manifest))) throw new Error(`hash mismatch for ${path}`);
      await cache.put("/" + path, new Response(bytes));
    }),
  );
  progress?.done();
  await cache.put(MANIFEST_PATH, new Response(manifestBytes));
  await cache.put(SIG_PATH, new Response(sig));
}

/**
 * Fetch + verify the manifest and every file, and store them as release-<v>.
 * Returns {status: "installed" | "staged" | "repaired" | "not-upgrade", version}.
 * Throws (and leaves no partial cache of a NEW version) on verification failure.
 * Re-installing an already pinned version is allowed only when the signed
 * manifest hashes to the pinned manifestSha256 and the cache is damaged.
 * `deps.onProgress` (optional) hears the file download's progress (installProgress).
 */
export async function installRelease(deps) {
  const { meta } = deps;
  // Remember why an install was refused, so the page can tell a build from
  // another signer or channel (a warning) from an ordinary failure (network,
  // storage, a bad signature). Recording is best effort: it never hides the error.
  const record = async (refusal) => {
    try {
      const state = await meta.get();
      if ((state.refusal ?? null) === null && refusal === null) return;
      await meta.set({ ...state, refusal });
    } catch { /* storage trouble: the install error is what matters */ }
  };
  try {
    const r = await installReleaseInner(deps);
    await record(null);
    return r;
  } catch (e) {
    await record(e instanceof SignerMismatch ? { channel: e.channel, signer: e.signer } : null);
    throw e;
  }
}

/** A validly signed build from another signer or channel than the installed one. */
class SignerMismatch extends Error {
  constructor(message, channel, signer) {
    super(message);
    this.channel = channel;
    this.signer = signer;
  }
}

async function installReleaseInner({ fetchFn, caches, meta, publicKeyB64, locks, onProgress }) {
  const pubKey = decodePublicKey(publicKeyB64); // throws first: no network on placeholder
  return withLock(locks, async () => {
    const [manifestBytes, sig] = await Promise.all([
      fetchOk(fetchFn, MANIFEST_PATH),
      fetchOk(fetchFn, SIG_PATH),
    ]);
    if (!(await verifyManifest(manifestBytes, sig, pubKey))) {
      throw new Error("manifest signature invalid");
    }
    const manifest = parseManifest(manifestBytes);
    await checkSigner(manifest, pubKey);
    const pin = {
      version: manifest.version,
      channel: manifest.channel,
      signer: manifest.signer,
      manifestSha256: await sha256Hex(manifestBytes),
    };
    const state = await meta.get();
    // An install is bound to the signer and channel it started from. A build
    // from another signer (a new CI build's throwaway key, an owner release
    // over a CI build or the reverse) is never installed over it, whatever its
    // version; the page keeps running what the user installed and says so.
    for (const p of [state.current, state.staged]) {
      if (p && (p.channel !== pin.channel || p.signer !== pin.signer)) {
        throw new SignerMismatch(
          `this site now serves a ${pin.channel} build from another signer than the installed ${p.channel ?? "?"} build; not installed`,
          pin.channel,
          pin.signer,
        );
      }
    }
    const name = RELEASE_CACHE_PREFIX + manifest.version;
    const same = [state.current, state.staged].find((p) => p && p.version === manifest.version);
    if (same) {
      if (same.manifestSha256 !== pin.manifestSha256) {
        throw new Error("manifest differs from the pinned release of the same version");
      }
      const cache = await caches.open(name);
      if (await cacheHealthy(cache, manifest, manifestBytes)) return { status: "not-upgrade", version: manifest.version };
      await fill(cache, fetchFn, manifest, manifestBytes, sig, onProgress); // repair in place
      return { status: "repaired", version: manifest.version };
    }
    const known = Math.max(state.current?.version ?? -1, state.staged?.version ?? -1);
    if (!isUpgrade(known < 0 ? null : known, manifest.version)) {
      return { status: "not-upgrade", version: manifest.version };
    }
    await caches.delete(name);
    try {
      await fill(await caches.open(name), fetchFn, manifest, manifestBytes, sig, onProgress);
    } catch (e) {
      await caches.delete(name);
      throw e;
    }
    if (state.current) {
      await meta.set({ ...state, staged: pin });
      return { status: "staged", version: manifest.version };
    }
    await meta.set({ ...state, current: pin, staged: null });
    return { status: "installed", version: manifest.version };
  });
}

/**
 * Promote the staged release to current, but only when no client is open
 * (never swap code under a running app). Prunes caches older than current.
 */
export async function activateStaged({ caches, meta, hasClients, locks }) {
  return withLock(locks, async () => {
    if (hasClients) return false;
    const state = await meta.get();
    let promoted = false;
    if (state.staged) {
      state.current = state.staged;
      state.staged = null;
      await meta.set(state);
      promoted = true;
    }
    if (state.current) {
      for (const k of await caches.keys()) {
        const v = versionOf(k);
        if (v !== null && v < state.current.version) await caches.delete(k);
      }
    }
    return promoted;
  });
}

/**
 * Load a pinned release (default: current; which="staged" for the staged one,
 * null if none), re-verifying its cached manifest signature and pin.
 */
export async function loadRelease({ caches, meta, publicKeyB64, which = "current" }) {
  const pubKey = decodePublicKey(publicKeyB64);
  const pin = (await meta.get())[which];
  if (!pin) {
    if (which === "current") throw new Error("no release installed");
    return null;
  }
  const cache = await caches.open(RELEASE_CACHE_PREFIX + pin.version);
  const [m, s] = await Promise.all([cache.match(MANIFEST_PATH), cache.match(SIG_PATH)]);
  if (!m || !s) throw new Error("cached release is incomplete");
  const manifestBytes = new Uint8Array(await m.arrayBuffer());
  const sig = new Uint8Array(await s.arrayBuffer());
  if (!(await verifyManifest(manifestBytes, sig, pubKey))) throw new Error("cached manifest signature invalid");
  if ((await sha256Hex(manifestBytes)) !== pin.manifestSha256) throw new Error("cached manifest does not match pin");
  const manifest = parseManifest(manifestBytes);
  await checkSigner(manifest, pubKey);
  if (manifest.version !== pin.version) throw new Error("cached manifest version mismatch");
  if (manifest.channel !== pin.channel || manifest.signer !== pin.signer) throw new Error("cached manifest does not match pin");
  return { manifest, cache, manifestBytes, sig };
}

// ---- request handling ---------------------------------------------------

const DOCUMENT_DESTINATIONS = ["document", "iframe", "frame", "embed", "object"];

/**
 * Always returns a Response; the network is never consulted. /tunnel (a
 * WebSocket upgrade never reaches the SW) and everything unlisted is 404;
 * manifest.json / manifest.sig are served from the verified pinned release,
 * but never as a navigation target.
 */
export async function handleRequest(request, { release, origin }) {
  const url = new URL(request.url);
  if (url.origin !== origin) return Response.error(); // app code never fetches cross-origin
  const { manifest, cache } = release;
  const head = request.method === "HEAD";
  const get = request.method === "GET" || head;
  const isDoc = request.mode === "navigate" || DOCUMENT_DESTINATIONS.includes(request.destination);

  if (url.pathname === MANIFEST_PATH || url.pathname === SIG_PATH) {
    if (!get || isDoc) return notFound(manifest, head);
    const bytes = url.pathname === MANIFEST_PATH ? release.manifestBytes : release.sig;
    return buildResponse(url.pathname.slice(1), bytes, manifest, { head });
  }
  const path = url.pathname === "/" ? APP_ENTRY : url.pathname.slice(1);
  if (!get || !Object.hasOwn(manifest.files, path)) return notFound(manifest, head);
  const hit = await cache.match("/" + path);
  if (!hit) return Response.error();
  const bytes = new Uint8Array(await hit.arrayBuffer());
  if (!(await checkFile(path, bytes, manifest))) return Response.error(); // cache tampered
  return buildResponse(path, bytes, manifest, { head });
}
