// SPDX-License-Identifier: AGPL-3.0-only
// web/bootstrap.js against fake browser globals (it is a plain page script).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const SRC = readFileSync(new URL("../bootstrap.js", import.meta.url), "utf8");
const settle = () => new Promise((r) => setTimeout(r, 0));

/** A fake element: attributes, `hidden` and text only (what bootstrap.js touches). */
function fakeEl() {
  const attrs = new Map();
  return {
    textContent: "", hidden: true, attrs,
    setAttribute: (k, v) => { attrs.set(k, String(v)); },
    removeAttribute: (k) => { attrs.delete(k); },
    getAttribute: (k) => attrs.get(k) ?? null,
    hasAttribute: (k) => attrs.has(k),
  };
}

function page({ pathname = "/", controller = null, reg = { installing: {} }, reducedMotion = false } = {}) {
  const nav = [];
  const listeners = {};
  const status = fakeEl();
  status.hidden = false;
  const els = { status, loading: fakeEl(), progress: fakeEl() };
  els.progress.hidden = false;
  const sw = {
    controller,
    registered: 0,
    addEventListener: (t, f) => { listeners[t] = f; },
    startMessages: () => { sw.started = true; },
    register: async () => { sw.registered++; return reg; },
  };
  const ctx = {
    document: { getElementById: (id) => els[id] ?? null },
    matchMedia: (q) => ({ matches: q === "(prefers-reduced-motion: reduce)" && reducedMotion }),
    navigator: { serviceWorker: sw },
    location: {
      pathname,
      reload: () => nav.push(["reload"]),
      replace: (u) => nav.push(["replace", u]),
    },
    setTimeout: () => 0,
  };
  vm.runInNewContext(SRC, ctx);
  return { nav, sw, status, els, fire: (t, e) => listeners[t]?.(e) };
}

test("controlled_index_html_goes_to_app_without_reload_loop", async () => {
  // The worker serves the signed bootstrap as /index.html: reloading it would
  // show this page again forever.
  const p = page({ pathname: "/index.html", controller: {} });
  await settle();
  assert.deepEqual(p.nav, [["replace", "/"]]);
  assert.equal(p.sw.registered, 0);
});

test("controlled_root_showing_bootstrap_does_not_loop", async () => {
  const p = page({ pathname: "/", controller: {} });
  await settle();
  assert.deepEqual(p.nav, []);
  assert.match(p.status.textContent, /reload/i);
});

test("shift_reload_with_active_worker_navigates_to_app", async () => {
  // Shift+Reload: the page is uncontrolled although the worker is active, so
  // controllerchange never fires.
  const p = page({ pathname: "/", controller: null, reg: { active: { addEventListener() {} } } });
  await settle();
  assert.deepEqual(p.nav, [["replace", "/"]]);
});

test("first_install_waits_for_controller_then_enters_app_once", async () => {
  const p = page({ pathname: "/index.html", controller: null, reg: { installing: { addEventListener() {} } } });
  await settle();
  assert.deepEqual(p.nav, [], "not before the worker controls the page");
  p.fire("controllerchange");
  p.fire("controllerchange");
  assert.deepEqual(p.nav, [["replace", "/"]]);
});

test("bootstrap page is dark from the first frame without inline style", () => {
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  assert.match(html, /<meta name="color-scheme" content="dark">/);
  // The CSP allows style-src 'self' plus the renderer's hash only: no inline style here.
  assert.ok(!/<style|\sstyle=/i.test(html), "no inline style");
});

const progressMsg = (received, total) => ({ data: { type: "install-progress", received, total } });

test("first_load_shows_wasm_download_progress", async () => {
  const p = page({ pathname: "/index.html", reg: { installing: { addEventListener() {} } } });
  await settle();
  const { loading, progress } = p.els;
  assert.equal(p.sw.started, true, "messages from the installing worker are taken at once");
  assert.equal(loading.hidden, false, "shown while the worker installs");
  assert.equal(loading.textContent, "", "the label is static HTML (index.html)");
  assert.equal(progress.hasAttribute("value"), false, "indeterminate until a size is known");
  p.fire("message", progressMsg(512, 2048));
  assert.equal(progress.getAttribute("max"), "2048");
  assert.equal(progress.getAttribute("value"), "512");
  assert.equal(progress.hidden, false);
  // Anything else is ignored: other shapes, extra keys (no URL or path is ever shown), bad numbers.
  for (const bad of [
    { type: "install-progress", received: 1, total: 4, url: "/core/x.wasm" },
    { type: "install-progress", received: -1, total: 4 },
    { type: "install-progress", received: 1.5, total: 4 },
    { type: "install-progress", received: "1", total: 4 },
    { type: "install-progress", received: 1, total: "4" },
    { type: "other", received: 1, total: 4 },
    null, "install-progress",
  ]) p.fire("message", { data: bad });
  assert.equal(progress.getAttribute("value"), "512");
  // Never past the end.
  p.fire("message", progressMsg(9000, 2048));
  assert.equal(progress.getAttribute("value"), "2048");
  assert.equal(p.status.textContent, "", "the status line is left to the install outcome");
});

test("install_progress_of_unknown_size_is_indeterminate_and_hidden_for_reduced_motion", async () => {
  const p = page({ pathname: "/index.html", reg: { installing: { addEventListener() {} } } });
  await settle();
  p.fire("message", progressMsg(10, 100));
  p.fire("message", progressMsg(20, null));
  assert.equal(p.els.progress.hasAttribute("value"), false);
  assert.equal(p.els.progress.hidden, false);
  const still = page({ pathname: "/index.html", reg: { installing: { addEventListener() {} } }, reducedMotion: true });
  await settle();
  assert.equal(still.els.loading.hidden, false, "the label stays");
  assert.equal(still.els.progress.hidden, true, "no animated bar for reduced motion");
  still.fire("message", progressMsg(10, 100));
  assert.equal(still.els.progress.hidden, false, "a determinate bar does not animate");
});

test("a_failed_install_hides_the_progress", async () => {
  const listeners = {};
  const worker = { state: "installing", addEventListener: (t, f) => { listeners[t] = f; } };
  const p = page({ pathname: "/index.html", reg: { installing: worker } });
  await settle();
  p.fire("message", progressMsg(10, 100));
  worker.state = "redundant";
  listeners.statechange();
  assert.equal(p.els.loading.hidden, true);
  assert.match(p.status.textContent, /could not be verified/);
  // A report still in flight from the failed install never shows the bar again.
  p.fire("message", progressMsg(50, 100));
  p.fire("message", progressMsg(60, null));
  assert.equal(p.els.loading.hidden, true);
});

test("index_html_has_the_progress_markup_with_desktops_label", () => {
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  assert.match(html, /<div id="loading" hidden>\s*<label for="progress">Loading\.\.\.<\/label>\s*<progress id="progress"><\/progress>\s*<\/div>/);
});
