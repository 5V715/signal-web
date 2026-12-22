// SPDX-License-Identifier: AGPL-3.0-only
// Bootstrap: install the verifying service worker, wait until it controls this
// page, then navigate to the verified app (served by the worker as "/").
const status = document.getElementById("status");
const say = (msg) => { status.textContent = msg; };

// Install progress from the service worker (sw-src.mjs reportProgress): exactly
// {type: "install-progress", received, total}, non-negative integers, total null while a
// size is unknown. Display only: the worker verifies every file whatever it reports.
const loading = document.getElementById("loading");
const bar = document.getElementById("progress");
const reducedMotion = () => globalThis.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches === true;
const count = (v) => Number.isSafeInteger(v) && v >= 0;
let failed = false; // the install failed: reports still in flight never show the bar again

function showProgress(received, total) {
  if (!loading || !bar || failed) return;
  loading.hidden = false;
  if (total === null) {
    bar.removeAttribute("value"); // indeterminate: the browser animates it
    bar.hidden = reducedMotion();
    return;
  }
  bar.setAttribute("max", String(Math.max(total, 1)));
  bar.setAttribute("value", String(Math.min(received, total)));
  bar.hidden = false;
}

function hideProgress() {
  if (loading) loading.hidden = true;
}

function onWorkerMessage(e) {
  const d = e?.data;
  if (d === null || typeof d !== "object" || Array.isArray(d)) return;
  const keys = Object.keys(d).sort();
  if (keys.length !== 3 || keys[0] !== "received" || keys[1] !== "total" || keys[2] !== "type") return;
  if (d.type !== "install-progress" || !count(d.received) || !(d.total === null || count(d.total))) return;
  showProgress(d.received, d.total);
}

// register() is a TrustedScriptURL sink under the signed CSP's
// `require-trusted-types-for 'script'`; the CSP allows this policy name.
const SW_URL = "/sw.js";
function swScriptUrl() {
  if (!globalThis.trustedTypes) return SW_URL;
  const policy = trustedTypes.createPolicy("signal-web-script-url", {
    createScriptURL: (s) => {
      if (s !== SW_URL) throw new TypeError("refusing unexpected service worker URL");
      return s;
    },
  });
  return policy.createScriptURL(SW_URL);
}

async function main() {
  if (!("serviceWorker" in navigator)) {
    say("This browser does not support service workers, which signal-web needs to verify its code. Please use a current Chrome, Firefox or Safari (and not a private window that disables them).");
    return;
  }
  // The worker serves the verified app at "/" only (it serves this page as
  // /index.html), so navigate there rather than reloading the current URL.
  let entered = false;
  const enterApp = () => {
    if (entered) return;
    entered = true;
    location.replace("/");
  };
  if (navigator.serviceWorker.controller) {
    if (location.pathname === "/") {
      // Controlled, yet "/" showed the installer: navigating again would loop.
      say("The service worker did not serve the app. Reload to retry; if this persists, report it.");
      return;
    }
    enterApp();
    return;
  }
  navigator.serviceWorker.addEventListener("controllerchange", enterApp, { once: true });
  navigator.serviceWorker.addEventListener("message", onWorkerMessage);
  // Deliver the worker's messages now, not only once the page has loaded.
  navigator.serviceWorker.startMessages?.();
  const reg = await navigator.serviceWorker.register(swScriptUrl(), { updateViaCache: "none" });
  if (reg.active) {
    // Already active but not controlling (Shift+Reload bypasses the worker):
    // controllerchange will not fire; a normal navigation is controlled.
    enterApp();
    return;
  }
  const worker = reg.installing ?? reg.waiting ?? reg.active;
  showProgress(0, null); // until the worker reports sizes
  worker?.addEventListener("statechange", () => {
    if (worker.state === "redundant") {
      failed = true;
      hideProgress();
      say("Installation failed: the app code could not be verified against the pinned release key. Do not enter any secrets. Reload to retry, or report this.");
    }
  });
  setTimeout(() => {
    if (!navigator.serviceWorker.controller) say("Still waiting for the service worker. If this persists, installation was refused; check the browser console.");
  }, 30000);
}

main().catch((e) => say("Could not start: " + (e?.message ?? e)));
