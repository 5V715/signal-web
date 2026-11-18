// SPDX-License-Identifier: AGPL-3.0-only
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";

let S;
before(async () => {
  installDom();
  S = await import("../build/shell-app.js");
});


function fakeEnv({ lock = true, integrity = async () => ({ version: 7 }) } = {}) {
  const { document } = installDom();
  const env = {
    doc: document,
    deviceName: "signal-web (Test)",
    workers: [], renderers: [], opened: [], lostCb: null, alertCb: null,
    acquireLock: async (onLost) => { env.lostCb = onLost; return lock; },
    checkIntegrity: async (onAlert) => { env.alertCb = onAlert; return integrity(); },
    spawnWorker(onEvent) {
      const w = { sent: [], terminated: false, emit: (e) => onEvent(e), post: (c) => w.sent.push(c), terminate: () => { w.terminated = true; } };
      env.workers.push(w);
      return w;
    },
    mountRenderer(onAction) {
      const r = { got: [], destroyed: false, act: (a) => onAction(a), post: (u) => r.got.push(u), destroy: () => { r.destroyed = true; } };
      env.renderers.push(r);
      return r;
    },
    openWindow: (u) => env.opened.push(u),
  };
  return env;
}

const screens = (r) => r.got.filter((u) => u.t === "screen").map((u) => u.screen);

test("second_tab_gets_other_tab_screen", async () => {
  const env = fakeEnv({ lock: false });
  const h = await S.startShell(env);
  assert.equal(h.screen, "otherTab");
  assert.equal(env.workers.length, 0, "no core worker in a second tab");
  assert.equal(env.renderers.length, 0);
  assert.match(env.doc.body.textContent, /open in another tab/);
});

test("integrity_failure_at_boot_refuses_to_start", async () => {
  const env = fakeEnv({ integrity: async () => { throw new Error("no controller"); } });
  const h = await S.startShell(env);
  assert.equal(h.screen, "integrityAlert");
  assert.equal(env.workers.length, 0);
  assert.match(env.doc.body.textContent, /could not be verified/);
});

test("integrity_alert_locks_and_refuses_unlock", async () => {
  const env = fakeEnv();
  const h = await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  assert.deepEqual(r.got[0], { t: "release", version: 7 });
  w.emit({ t: "state", state: "unlock" });
  assert.deepEqual(screens(r), ["unlock"]);
  env.alertCb({ type: "integrity-alert" });
  assert.equal(h.screen, "integrityAlert");
  assert.deepEqual(w.sent.at(-1), { t: "lock" });
  assert.ok(r.destroyed, "renderer (and its passphrase field) removed");
  r.act({ t: "submitPassphrase", value: "hunter22" });
  assert.ok(!w.sent.some((c) => c.t === "unlock"), "unlock refused");
  w.emit({ t: "state", state: "unlock" }); // lock acknowledged
  assert.ok(w.terminated);
  w.emit({ t: "state", state: "chats" });
  assert.equal(h.screen, "integrityAlert", "cannot leave the alert");
  assert.match(env.doc.body.textContent, /could not be verified/);
});

test("lost_lock_stops_the_client", async () => {
  const env = fakeEnv();
  const h = await S.startShell(env);
  env.lostCb();
  assert.equal(h.screen, "otherTab");
  assert.deepEqual(env.workers[0].sent.at(-1), { t: "lock" });
  assert.ok(env.renderers[0].destroyed);
});

test("passphrase_is_forwarded_once", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "create" });
  r.act({ t: "submitPassphrase", value: "correct horse" });
  r.act({ t: "submitPassphrase", value: "correct horse" }); // double submit while pending
  assert.deepEqual(w.sent, [{ t: "unlock", passphrase: "correct horse", create: true }]);
  w.emit({ t: "error", where: "unlock", code: "failed", message: "x" });
  r.act({ t: "submitPassphrase", value: "again" });
  assert.equal(w.sent.length, 2);
});

test("invalid_actions_are_dropped_by_the_shell", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  for (const bad of [null, "lock", { t: "lock", x: { toString: 1 } }.x, { t: "unlock", passphrase: "p", create: false },
    { t: "sendText", convId: "c" }, { t: "openConversation", id: 1 }, { t: "eval", code: "1" }]) r.act(bad);
  assert.deepEqual(w.sent, []);
  r.act({ t: "openConversation", id: "c1" });
  r.act({ t: "sendText", convId: "c1", text: "hi" });
  r.act({ t: "loadMore", convId: "c1", before: 5 });
  assert.deepEqual(w.sent, [
    { t: "openConversation", convId: "c1" }, { t: "sendText", convId: "c1", text: "hi" },
    { t: "loadMore", convId: "c1", before: 5 },
  ]);
  // actions for the wrong screen are dropped too
  w.emit({ t: "state", state: "link" });
  r.act({ t: "sendText", convId: "c1", text: "hi" });
  r.act({ t: "submitPassphrase", value: "pw" });
  assert.equal(w.sent.length, 3);
  r.act({ t: "startLinking" });
  assert.deepEqual(w.sent.at(-1), { t: "startLinking", deviceName: "signal-web (Test)" });
});

test("invalid_worker_events_are_dropped", async () => {
  const env = fakeEnv();
  const h = await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  const before = r.got.length;
  for (const bad of [null, { t: "state", state: "integrityAlert" }, { t: "screen", screen: "chats" }, { t: "messages" }]) w.emit(bad);
  assert.equal(r.got.length, before);
  assert.equal(h.screen, null);
  w.emit({ t: "conversations", items: [] });
  assert.deepEqual(r.got.at(-1), { t: "conversations", items: [] });
});

test("lock_remounts_a_fresh_renderer", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  w.emit({ t: "state", state: "chats" });
  const first = env.renderers[0];
  first.act({ t: "lock" });
  assert.deepEqual(w.sent.at(-1), { t: "lock" });
  w.emit({ t: "state", state: "unlock" });
  assert.ok(first.destroyed, "renderer that showed messages is discarded before the passphrase screen");
  const second = env.renderers[1];
  assert.deepEqual(screens(second), ["unlock"]);
  assert.deepEqual(second.got[0], { t: "release", version: 7 });
});

test("open_link_is_confirmed_with_punycode", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  r.act({ t: "openLink", url: "https://аpple.com/login" }); // Cyrillic а
  assert.deepEqual(env.opened, [], "nothing opens without confirmation");
  const dialog = env.doc.querySelector("[role=dialog]");
  assert.ok(dialog);
  assert.match(dialog.textContent, /xn--pple-43d\.com/);
  assert.ok(!dialog.textContent.includes("аpple"), "unicode host not shown");
  dialog.querySelector("button.open").dispatchEvent(new env.doc.defaultView.Event("click"));
  assert.deepEqual(env.opened, ["https://xn--pple-43d.com/login"]);
  assert.equal(env.doc.querySelector("[role=dialog]"), null);

  r.act({ t: "openLink", url: "https://example.org/" });
  env.doc.querySelector("[role=dialog] button.cancel").dispatchEvent(new env.doc.defaultView.Event("click"));
  assert.equal(env.opened.length, 1);
  assert.equal(env.doc.querySelector("[role=dialog]"), null);
});

test("non_http_links_are_refused", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  env.workers[0].emit({ t: "state", state: "chats" });
  for (const url of ["javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "blob:https://x/1", "not a url"]) {
    env.renderers[0].act({ t: "openLink", url });
    assert.equal(env.doc.querySelector("[role=dialog] button.open"), null, url);
  }
  assert.deepEqual(env.opened, []);
});
