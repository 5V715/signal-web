// SPDX-License-Identifier: AGPL-3.0-only
// Module service worker. Registered with {type: "module", updateViaCache: "none"}.
// Embeds the pinned release key, installs only signed releases and serves every
// same-origin app response itself, with headers taken from the signed manifest.
import { installRelease, activateStaged, loadRelease, handleRequest, idbMeta } from "./release.mjs";

// Task 16's bundle script substitutes this value. The placeholder refuses install.
const RELEASE_PUBLIC_KEY_B64 = "__RELEASE_PUBLIC_KEY__";

const UPDATE_INTERVAL_MS = 6 * 60 * 60 * 1000;
const meta = idbMeta();
const deps = () => ({
  fetchFn: (u, i) => fetch(u, i),
  caches,
  meta,
  publicKeyB64: RELEASE_PUBLIC_KEY_B64,
});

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
  if (url.pathname === "/tunnel") return; // WebSocket upgrades bypass the SW anyway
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
    return handleRequest(request, { release, origin: self.location.origin, fetchFn: (u, i) => fetch(u, i) });
  })());
});

setInterval(() => { checkForUpdate(); }, UPDATE_INTERVAL_MS);
