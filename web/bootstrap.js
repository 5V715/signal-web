// SPDX-License-Identifier: AGPL-3.0-only
// Bootstrap: install the verifying service worker, wait until it controls this
// page, then reload into the verified app (served by the worker as "/").
const status = document.getElementById("status");
const say = (msg) => { status.textContent = msg; };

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
  const reload = () => location.reload();
  if (navigator.serviceWorker.controller) { reload(); return; }
  navigator.serviceWorker.addEventListener("controllerchange", reload, { once: true });
  const reg = await navigator.serviceWorker.register(swScriptUrl(), { updateViaCache: "none" });
  const worker = reg.installing ?? reg.waiting ?? reg.active;
  worker?.addEventListener("statechange", () => {
    if (worker.state === "redundant") {
      say("Installation failed: the app code could not be verified against the pinned release key. Do not enter any secrets. Reload to retry, or report this.");
    }
  });
  setTimeout(() => {
    if (!navigator.serviceWorker.controller) say("Still waiting for the service worker. If this persists, installation was refused; check the browser console.");
  }, 30000);
}

main().catch((e) => say("Could not start: " + (e?.message ?? e)));
