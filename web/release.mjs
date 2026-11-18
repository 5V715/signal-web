// SPDX-License-Identifier: AGPL-3.0-only
// Release install / activation / request serving. Dependencies (fetch, caches,
// meta store) are injected so everything is unit-testable without a browser.
import {
  decodePublicKey, verifyManifest, parseManifest, checkFile, isUpgrade, sha256Hex,
} from "./verify.mjs";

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
 * a Content-Type (from the fixed table, unless the manifest signs its own).
 */
export function buildResponse(path, bytes, manifest, { status = 200, head = false } = {}) {
  const headers = new Headers();
  for (const [k, v] of Object.entries(manifest.headers)) headers.set(k, v);
  if (!headers.has("content-type")) headers.set("Content-Type", contentTypeFor(path));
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

async function fetchOk(fetchFn, url) {
  const res = await fetchFn(url, { cache: "no-store" });
  if (!res.ok) throw new Error(`fetch ${url} failed: ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

/**
 * Fetch + verify the manifest and every file, and store them as release-<v>.
 * Returns {status: "installed" | "staged" | "not-upgrade", version}.
 * Throws (and leaves no partial cache) on any verification failure.
 */
export async function installRelease({ fetchFn, caches, meta, publicKeyB64 }) {
  const pubKey = decodePublicKey(publicKeyB64); // throws first: no network on placeholder
  const [manifestBytes, sig] = await Promise.all([
    fetchOk(fetchFn, MANIFEST_PATH),
    fetchOk(fetchFn, SIG_PATH),
  ]);
  if (!(await verifyManifest(manifestBytes, sig, pubKey))) {
    throw new Error("manifest signature invalid");
  }
  const manifest = parseManifest(manifestBytes);
  const state = await meta.get();
  const known = Math.max(state.current?.version ?? -1, state.staged?.version ?? -1);
  if (!isUpgrade(known < 0 ? null : known, manifest.version)) {
    return { status: "not-upgrade", version: manifest.version };
  }
  const name = RELEASE_CACHE_PREFIX + manifest.version;
  await caches.delete(name);
  try {
    const cache = await caches.open(name);
    await Promise.all(
      Object.keys(manifest.files).map(async (path) => {
        const bytes = await fetchOk(fetchFn, "/" + path);
        if (!(await checkFile(path, bytes, manifest))) throw new Error(`hash mismatch for ${path}`);
        await cache.put("/" + path, new Response(bytes));
      }),
    );
    await cache.put(MANIFEST_PATH, new Response(manifestBytes));
    await cache.put(SIG_PATH, new Response(sig));
  } catch (e) {
    await caches.delete(name);
    throw e;
  }
  const pin = { version: manifest.version, manifestSha256: await sha256Hex(manifestBytes) };
  if (state.current) {
    await meta.set({ ...state, staged: pin });
    return { status: "staged", version: manifest.version };
  }
  await meta.set({ ...state, current: pin, staged: null });
  return { status: "installed", version: manifest.version };
}

/**
 * Promote the staged release to current, but only when no client is open
 * (never swap code under a running app). Also prunes superseded caches.
 */
export async function activateStaged({ caches, meta, hasClients }) {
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
    const keep = RELEASE_CACHE_PREFIX + state.current.version;
    const stagedName = state.staged ? RELEASE_CACHE_PREFIX + state.staged.version : null;
    for (const k of await caches.keys()) {
      if (k.startsWith(RELEASE_CACHE_PREFIX) && k !== keep && k !== stagedName) await caches.delete(k);
    }
  }
  return promoted;
}

/** Load the pinned current release, re-verifying its cached manifest. */
export async function loadRelease({ caches, meta, publicKeyB64 }) {
  const pubKey = decodePublicKey(publicKeyB64);
  const { current } = await meta.get();
  if (!current) throw new Error("no release installed");
  const cache = await caches.open(RELEASE_CACHE_PREFIX + current.version);
  const [m, s] = await Promise.all([cache.match(MANIFEST_PATH), cache.match(SIG_PATH)]);
  if (!m || !s) throw new Error("cached release is incomplete");
  const manifestBytes = new Uint8Array(await m.arrayBuffer());
  const sig = new Uint8Array(await s.arrayBuffer());
  if (!(await verifyManifest(manifestBytes, sig, pubKey))) throw new Error("cached manifest signature invalid");
  if ((await sha256Hex(manifestBytes)) !== current.manifestSha256) throw new Error("cached manifest does not match pin");
  const manifest = parseManifest(manifestBytes);
  if (manifest.version !== current.version) throw new Error("cached manifest version mismatch");
  return { manifest, cache };
}

// ---- request handling ---------------------------------------------------

/**
 * Returns a Response to serve, or null to let the browser handle the request
 * natively (only /tunnel). Everything else is answered here.
 */
export async function handleRequest(request, { release, origin, fetchFn }) {
  const url = new URL(request.url);
  if (url.origin !== origin) return Response.error(); // app code never fetches cross-origin
  const { manifest, cache } = release;
  const head = request.method === "HEAD";
  const get = request.method === "GET" || head;

  if (url.pathname === "/tunnel") return null;
  if (url.pathname === MANIFEST_PATH || url.pathname === SIG_PATH) {
    if (!get) return notFound(manifest, head);
    return fetchFn(origin + url.pathname, { cache: "no-store" });
  }
  const path = url.pathname === "/" ? APP_ENTRY : url.pathname.slice(1);
  if (!get || !Object.hasOwn(manifest.files, path)) return notFound(manifest, head);
  const hit = await cache.match("/" + path);
  if (!hit) return Response.error();
  const bytes = new Uint8Array(await hit.arrayBuffer());
  if (!(await checkFile(path, bytes, manifest))) return Response.error(); // cache tampered
  return buildResponse(path, bytes, manifest, { head });
}
