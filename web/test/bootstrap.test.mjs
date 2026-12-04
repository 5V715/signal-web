// SPDX-License-Identifier: AGPL-3.0-only
// web/bootstrap.js against fake browser globals (it is a plain page script).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const SRC = readFileSync(new URL("../bootstrap.js", import.meta.url), "utf8");
const settle = () => new Promise((r) => setTimeout(r, 0));

function page({ pathname = "/", controller = null, reg = { installing: {} } } = {}) {
  const nav = [];
  const listeners = {};
  const status = { textContent: "" };
  const sw = {
    controller,
    registered: 0,
    addEventListener: (t, f) => { listeners[t] = f; },
    register: async () => { sw.registered++; return reg; },
  };
  const ctx = {
    document: { getElementById: () => status },
    navigator: { serviceWorker: sw },
    location: {
      pathname,
      reload: () => nav.push(["reload"]),
      replace: (u) => nav.push(["replace", u]),
    },
    setTimeout: () => 0,
  };
  vm.runInNewContext(SRC, ctx);
  return { nav, sw, status, fire: (t) => listeners[t]?.() };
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
