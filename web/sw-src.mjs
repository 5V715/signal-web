// SPDX-License-Identifier: AGPL-3.0-only
// SOURCE of the service worker (modular). Not shipped: `node web/build-sw.mjs` inlines it into the
// single-file classic script web/sw.js, registered with {updateViaCache: "none"}.
// Embeds the pinned release key, installs only signed releases and serves every
// same-origin app response itself, with headers taken from the signed manifest.
import { installRelease, activateStaged, loadRelease, handleRequest, idbMeta } from "./release.mjs";

// Task 16's bundle script substitutes this value. The placeholder refuses install.
const RELEASE_PUBLIC_KEY_B64 = "__RELEASE_PUBLIC_KEY__";

const UPDATE_INTERVAL_MS = 6 * 60 * 60 * 1000;
// __SW_TEST_META__ is a test seam (only the SW itself can define globals here).
const meta = globalThis.__SW_TEST_META__ ?? idbMeta();
const deps = () => ({
  fetchFn: (u, i) => fetch(u, i),
  caches,
  meta,
  publicKeyB64: RELEASE_PUBLIC_KEY_B64,
  locks: globalThis.navigator?.locks,
  onProgress: reportProgress,
});

// Install progress for the open pages (the first-load page shows it): numbers only, at
// most one report per PROGRESS_INTERVAL_MS, and always the last one. Display only: the
// install verifies every file whatever is reported.
const PROGRESS_INTERVAL_MS = 100;
let lastProgress = 0;
function reportProgress({ received, total, done }) {
  const now = Date.now();
  if (!done && now - lastProgress < PROGRESS_INTERVAL_MS) return;
  lastProgress = now;
  const msg = { type: "install-progress", received, total };
  self.clients.matchAll({ includeUncontrolled: true, type: "window" })
    .then((pages) => { for (const p of pages) p.postMessage(msg); })
    .catch(() => {});
}

let releasePromise = null; // memoised loaded release (pinned for this SW lifetime)
let installing = null; // serialises installs
let lastCheck = 0;

function checkForUpdate() {
  lastCheck = Date.now();
  installing ??= installRelease(deps())
    .catch((e) => console.warn("signal-web: update check failed:", e?.message))
    .finally(() => { installing = null; });
  return installing;
}

async function hasOpenClients() {
  return (await self.clients.matchAll({ includeUncontrolled: true, type: "window" })).length > 0;
}

// Cold start: promote a staged release only when no page is open, then load.
function ready() {
  releasePromise ??= (async () => {
    await activateStaged({ ...deps(), hasClients: await hasOpenClients() });
    return loadRelease(deps());
  })().catch((e) => { releasePromise = null; throw e; });
  return releasePromise;
}

self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const state = await meta.get();
    const first = !state.current;
    const r = await installRelease(deps()); // rejects on any failure -> install fails
    if (first && r.status === "installed") await self.skipWaiting();
  })());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) {
    event.respondWith(Response.error());
    return;
  }
  if (Date.now() - lastCheck > UPDATE_INTERVAL_MS) event.waitUntil(checkForUpdate());
  event.respondWith((async () => {
    let release;
    try {
      release = await ready();
    } catch (e) {
      return new Response("signal-web: no verified release installed", {
        status: 503,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
      });
    }
    return handleRequest(request, { release, origin: self.location.origin });
  })());
});

// The app shell asks for the SW-verified manifests (current + staged) so the
// integrity watcher never has to trust a network copy.
self.addEventListener("message", (event) => {
  if (event.data?.type !== "get-manifests" || !event.ports?.[0]) return;
  const port = event.ports[0];
  event.waitUntil((async () => {
    try {
      const cur = await ready();
      const staged = await loadRelease({ ...deps(), which: "staged" }).catch(() => null);
      const buf = (u8) => u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
      const refusal = (await meta.get()).refusal ?? null;
      port.postMessage({ current: buf(cur.manifestBytes), staged: staged ? buf(staged.manifestBytes) : null, refusal });
    } catch {
      port.postMessage({ current: null, staged: null, refusal: null });
    }
  })());
});

setInterval(() => { checkForUpdate(); }, UPDATE_INTERVAL_MS);
