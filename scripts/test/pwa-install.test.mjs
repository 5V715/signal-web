// SPDX-License-Identifier: AGPL-3.0-only
// The installable app in real headless Chrome: a signed dist (E2E_DIST, built and signed like
// the CI wasm job does, with its throwaway key) served by a plain origin with its signed
// .headers.json headers, as the relay serves it. The service worker installs the release and
// serves the app page; Chrome finds the web manifest there, parses it without errors, sees no
// installability error, and the manifest a page fetches comes from the SW's verified cache
// (never the network again) with the signed headers. Only runs with BUNDLE_E2E=1 and E2E_DIST
// (CI: wasm job). LAYOUT_TRACE=1 logs its progress.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { readFileSync, statSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { contentTypeFor } from "../../web/release.mjs";
import { browser, findChrome, sleep } from "./chrome.mjs";

const DIST = process.env.E2E_DIST ? resolve(process.env.E2E_DIST) : null;
const skip = process.env.BUNDLE_E2E === "1" && DIST ? false : "set BUNDLE_E2E=1 and E2E_DIST=<a signed dist> (needs Chrome)";
const trace = (...a) => { if (process.env.LAYOUT_TRACE) console.error("[pwa]", ...a); };

// Installability errors that only headless Chrome on a test runner reports, never this app's
// manifest, icons or service worker. Empty: Chrome reports none for this origin today.
// An id about the app's manifest, icons, start URL or service worker is never allowed here.
const ENV_ONLY = [];
/**
 * Ids the app itself causes, never environment-only: any id about the manifest, an icon, the
 * start URL or the service worker (no-manifest, no-acceptable-icon, cannot-download-icon,
 * no-matching-service-worker, manifest-*, start-url-*, …), and not-offline-capable.
 */
const APP_CAUSED = /manifest|icon|start-url|service-worker|^not-offline-capable$/;

/**
 * The dist at an origin: each file with the signed headers and the fixed content type, "/" as
 * index.html, nothing outside the dist and no dotfile (.headers.json is not served, as by the
 * relay). Counts the requests per path.
 */
function serveDist(dist) {
  const headers = JSON.parse(readFileSync(join(dist, ".headers.json"), "utf8"));
  const count = new Map();
  const srv = http.createServer((q, r) => {
    const path = new URL(q.url, "http://x").pathname;
    count.set(path, (count.get(path) ?? 0) + 1);
    let rel = null;
    try { rel = path === "/" ? "index.html" : decodeURIComponent(path.slice(1)); } catch { /* a malformed % escape */ }
    if (rel === null || rel.includes("\0")) {
      r.writeHead(400, { ...headers, "content-type": "text/plain; charset=utf-8" });
      r.end("Bad request");
      return;
    }
    const file = resolve(dist, rel);
    const inside = relative(dist, file);
    let ok = (q.method === "GET" || q.method === "HEAD") && inside !== "" && !inside.startsWith("..")
      && !inside.split(sep).some((p) => p.startsWith("."));
    try { ok = ok && statSync(file).isFile(); } catch { ok = false; }
    if (!ok) {
      r.writeHead(404, { ...headers, "content-type": "text/plain; charset=utf-8" });
      r.end("Not found");
      return;
    }
    const body = readFileSync(file);
    r.writeHead(200, { ...headers, "content-type": contentTypeFor(rel), "content-length": body.length });
    r.end(q.method === "HEAD" ? undefined : body);
  });
  return { srv, headers, count: (p) => count.get(p) ?? 0 };
}

test("pwa_manifest_is_served_signed_by_the_service_worker_and_installable", { skip, timeout: 240000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srv, headers, count } = serveDist(DIST);
  const csp = headers["Content-Security-Policy"];
  assert.ok(csp, ".headers.json has a Content-Security-Policy");
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const origin = `http://127.0.0.1:${srv.address().port}`;
  let b = null;
  try {
    b = await browser(chrome, "pwa-e2e-");
    await b.send("Page.navigate", { url: origin + "/" }, b.sessionId);
    // bootstrap.js installs the SW (it verifies and caches the signed release), then goes to
    // "/", which the SW serves as index-app.html (the shell: ./shell.js).
    const APP = `!!navigator.serviceWorker.controller && location.pathname === "/"
      && !!document.querySelector('link[rel=manifest]') && !!document.querySelector('script[src="./shell.js"]')`;
    let onApp = false;
    for (let i = 0; i < 240 && !onApp; i++) {
      onApp = await b.ev(APP).catch(() => false); // a navigation may destroy the context mid-call
      if (!onApp) await sleep(500);
    }
    assert.ok(onApp, "the SW controls the page and serves the app page with its manifest link within 120 s: "
      + await b.ev("document.documentElement.outerHTML.slice(0, 2000)").catch((e) => String(e)));
    trace("app page", count("/manifest.webmanifest"));
    assert.equal(await b.ev(`document.querySelector('link[rel=manifest]').href`), origin + "/manifest.webmanifest");

    const before = count("/manifest.webmanifest");
    assert.ok(before >= 1, "the manifest was fetched from the network at least once before the SW took over");
    const am = await b.send("Page.getAppManifest", {}, b.sessionId);
    trace("getAppManifest", JSON.stringify({ url: am.url, errors: am.errors }));
    assert.equal(am.url, origin + "/manifest.webmanifest");
    assert.deepEqual(am.errors, []);
    assert.equal(JSON.parse(am.data).name, "Signal Web");

    const { installabilityErrors: errs } = await b.send("Page.getInstallabilityErrors", {}, b.sessionId);
    trace("installability", JSON.stringify(errs));
    for (const e of errs) assert.ok(!APP_CAUSED.test(e.errorId), `an app-caused installability error: ${e.errorId}`);
    assert.deepEqual(errs.map((e) => e.errorId).filter((id) => !ENV_ONLY.includes(id)), [], "installable");

    const atFetch = count("/manifest.webmanifest");
    const got = await b.ev(`fetch("/manifest.webmanifest", { cache: "no-store" }).then(async (r) => ({ status: r.status,
      type: r.headers.get("content-type"), csp: r.headers.get("content-security-policy"), name: JSON.parse(await r.text()).name }))`);
    assert.deepEqual(got, { status: 200, type: "application/manifest+json", csp, name: "Signal Web" });
    assert.equal(count("/manifest.webmanifest"), atFetch, "the SW served the manifest from its verified cache, not the network");
    assert.equal(atFetch, before, "Chrome's own manifest fetch went through the SW too");
  } finally {
    await b?.close();
    srv.close();
  }
});

// Always runs: ENV_ONLY may never excuse an error the app itself causes.
test("env_only_installability_errors_are_never_app_caused", () => {
  for (const id of ["no-manifest", "no-acceptable-icon", "cannot-download-icon", "no-matching-service-worker",
    "not-offline-capable", "manifest-empty", "start-url-not-valid", "manifest-missing-suitable-icon"]) {
    assert.ok(APP_CAUSED.test(id), id);
  }
  for (const id of ENV_ONLY) assert.ok(!APP_CAUSED.test(id), `ENV_ONLY lists an app-caused id: ${id}`);
});
