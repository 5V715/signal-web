// SPDX-License-Identifier: AGPL-3.0-only
import { test } from "node:test";
import assert from "node:assert/strict";
import { startWorker, qrRows, PAGE_SIZE } from "../build/worker-logic.js";
import { LIMITS } from "../build/protocol.js";

const tick = () => new Promise((r) => setTimeout(r, 0));
const conv = { id: "aci:1", kind: "direct", title: "Lena", lastTs: 5, unread: 2 };
const msg = (over = {}) => ({ id: "a.1", convId: "aci:1", sender: "a", ts: 1, body: "hi", outgoing: false, status: "received", ...over });

function fakeCore({ linked = true, approve = true } = {}) {
  const calls = [];
  let onEvent = null;
  let onUrl = null;
  let finishLink = null;
  const links = [];
  const client = {
    isLinked: async () => linked,
    startLinking: (name, cb) => { calls.push(["startLinking", name]); onUrl = cb; return new Promise((res, rej) => { finishLink = { res, rej }; links.push(finishLink); }); },
    connect: async (cb) => { calls.push(["connect"]); onEvent = cb; },
    conversations: async () => JSON.stringify([conv, { bogus: true }]),
    messages: async (c, b, l) => { calls.push(["messages", c, b, l]); return JSON.stringify([msg(), msg({ id: "x", convId: "other" })]); },
    sendText: async (c, t) => { calls.push(["sendText", c, t]); return JSON.stringify({ message: msg({ id: "me.2", outgoing: true, status: "sent", body: t }), syncOk: true, persistError: null }); },
    lock: async () => { calls.push(["lock"]); },
    free: () => calls.push(["free"]),
  };
  let onState = null;
  const core = {
    calls, client, links,
    emit: (e) => onEvent(JSON.stringify(e)),
    scan: (url) => onUrl(url),
    finishLink: () => finishLink.res(),
    failLink: (m) => finishLink.rej(new Error(m)),
    sessionState: (s, r) => onState(s, r),
    // Resolves at once; the session then reports through the callbacks.
    pair: async (relay, name, onOffer, onSas, st) => {
      calls.push(["pair", relay, name]);
      onState = st;
      setTimeout(() => {
        st("pairing");
        onOffer("signal-web-pair:v1:abc");
        onSas("123456");
        st("awaitingApproval");
        if (approve) st("active");
        else st("closed", "denied");
      }, 0);
      return client;
    },
    qrMatrix: async (text) => ({ size: 21, modules: Uint8Array.from({ length: 441 }, (_, i) => i % 2) }),
  };
  return core;
}

async function boot(opts) {
  const core = fakeCore(opts);
  const out = [];
  const h = startWorker(core, "wss://relay.example", (e) => out.push(e));
  await tick();
  return { core, out, h };
}

test("reports_initial_state", async () => {
  // Nothing is stored in the browser: always the unlock screen.
  assert.deepEqual((await boot()).out, [{ t: "state", state: "unlock" }]);
});

test("denied_pairing_is_reported", async () => {
  const { core, out, h } = await boot({ approve: false });
  await h({ t: "unlock", passphrase: "pw", create: false });
  assert.deepEqual(out.slice(-2), [
    { t: "state", state: "unlock" },
    { t: "error", where: "unlock", code: "failed", message: "denied" },
  ]);
  assert.deepEqual(core.calls[0], ["pair", "wss://relay.example", "signal-web (browser)"]);
  assert.ok(!core.calls.some((c) => c[0] === "connect"));
});

test("vault_session_closing_locks_the_ui", async () => {
  const { core, out, h } = await boot();
  await h({ t: "unlock", passphrase: "pw", create: false });
  core.sessionState("closed", "terminated: replaced");
  assert.deepEqual(out.slice(-2), [
    { t: "state", state: "unlock" },
    { t: "error", where: "core", code: "failed", message: "vault session closed: terminated: replaced" },
  ]);
  await h({ t: "sendText", convId: "aci:1", text: "x" });
  assert.ok(!core.calls.some((c) => c[0] === "sendText"), "session gone: nothing sent");
});

test("unlock_connects_and_lists", async () => {
  const { core, out, h } = await boot();
  await h({ t: "unlock", passphrase: "pw", create: false });
  assert.ok(out.some((e) => e.t === "qr"), "the pairing offer is shown as a QR");
  assert.deepEqual(out.filter((e) => e.t !== "qr").slice(1), [
    { t: "state", state: "chats" },
    { t: "connection", state: "connecting" },
    { t: "connection", state: "online" },
    { t: "conversations", items: [conv] },
  ]);
  core.emit({ type: "messageAdded", message: msg({ body: "<b>x</b>" }) });
  assert.deepEqual(out.at(-1), { t: "messages", convId: "aci:1", items: [msg({ body: "<b>x</b>" })], append: true });
  core.emit({ type: "identityChanged", convId: "aci:1" });
  assert.deepEqual(out.at(-1), { t: "identityChanged", convId: "aci:1" });
  const n = out.length;
  core.emit({ type: "decryptionError", sender: null });
  core.emit({ type: "messageAdded", message: { evil: 1 } });
  assert.equal(out.length, n, "invalid/unshown events produce nothing");
});

test("invalid_commands_are_dropped", async () => {
  const { core, h } = await boot();
  for (const bad of [null, { t: "unlock", passphrase: "pw" }, { t: "submitPassphrase", value: "pw" }, { t: "lock", x: 1 }.x]) await h(bad);
  assert.deepEqual(core.calls, []);
});

test("messages_and_send", async () => {
  const { core, out, h } = await boot();
  await h({ t: "unlock", passphrase: "pw", create: false });
  await h({ t: "openConversation", convId: "aci:1" });
  assert.deepEqual(core.calls.at(-1).slice(0, 2), ["messages", "aci:1"]);
  assert.ok(Number.isNaN(core.calls.at(-1)[2]), "newest page");
  assert.equal(core.calls.at(-1)[3], PAGE_SIZE);
  assert.deepEqual(out.at(-1), { t: "messages", convId: "aci:1", items: [msg()], append: true }, "foreign conv filtered");
  await h({ t: "loadMore", convId: "aci:1", before: 1 });
  assert.deepEqual(core.calls.at(-1), ["messages", "aci:1", 1, PAGE_SIZE]);
  assert.equal(out.at(-1).append, false);
  await h({ t: "sendText", convId: "aci:1", text: "yo" });
  assert.deepEqual(out.at(-1).items[0].body, "yo");
});

test("oversized_body_is_truncated_not_dropped", async () => {
  const { core, out, h } = await boot();
  await h({ t: "unlock", passphrase: "pw", create: false });
  core.emit({ type: "messageAdded", message: msg({ body: "a".repeat(LIMITS.body + 10) }) });
  assert.equal(out.at(-1).items[0].body.length, LIMITS.body);
});

test("linking_shows_qr_then_chats", async () => {
  const { core, out, h } = await boot({ linked: false });
  await h({ t: "unlock", passphrase: "pw", create: false });
  assert.deepEqual(out.at(-1), { t: "state", state: "link" });
  const p = h({ t: "startLinking", deviceName: "signal-web (Test)" });
  await tick();
  assert.deepEqual(core.calls.at(-1), ["startLinking", "signal-web (Test)"]);
  assert.deepEqual(out.at(-1), { t: "linkStatus", status: "waiting" });
  core.scan("sgnl://linkdevice?uuid=x&pub_key=y");
  await tick();
  const qr = out.at(-1);
  assert.equal(qr.t, "qr");
  assert.equal(qr.size, 21);
  assert.equal(qr.modules.length, 21);
  assert.equal(qr.modules[0][1], true);
  assert.ok(!JSON.stringify(out).includes("sgnl://"), "link URL stays in the worker");
  await h({ t: "startLinking", deviceName: "again" }); // concurrent: ignored
  assert.equal(core.calls.filter((c) => c[0] === "startLinking").length, 1);
  core.finishLink();
  await p;
  assert.ok(out.some((e) => e.t === "state" && e.state === "chats"));
});

test("linking_failure_is_reported", async () => {
  const { core, out, h } = await boot({ linked: false });
  await h({ t: "unlock", passphrase: "pw", create: false });
  const p = h({ t: "startLinking", deviceName: "d" });
  await tick();
  core.failLink("timeout");
  await p;
  assert.deepEqual(out.slice(-2), [
    { t: "linkStatus", status: "error" },
    { t: "error", where: "link", code: "failed", message: "timeout" },
  ]);
});

test("lock_and_unlinked", async () => {
  const { core, out, h } = await boot();
  await h({ t: "unlock", passphrase: "pw", create: false });
  await h({ t: "lock" });
  assert.deepEqual(core.calls.slice(-2), [["lock"], ["free"]]);
  assert.deepEqual(out.at(-1), { t: "state", state: "unlock" });
  await h({ t: "sendText", convId: "aci:1", text: "x" });
  assert.ok(!core.calls.some((c) => c[0] === "sendText"), "locked: nothing sent");

  await h({ t: "unlock", passphrase: "pw", create: false });
  core.emit({ type: "unlinked" });
  assert.deepEqual(out.slice(-2), [{ t: "unlinked" }, { t: "state", state: "create" }]);
});

test("qr_rows_shape", () => {
  assert.deepEqual(qrRows(2, Uint8Array.of(1, 0, 0, 1)), [[true, false], [false, true]]);
  assert.throws(() => qrRows(3, Uint8Array.of(1)));
});

test("lock_during_pairing_cancels_it", async () => {
  const core = fakeCore();
  const pair = core.pair;
  core.pair = async (...a) => { const c = await pair(...a); return c; };
  const out = [];
  const h = startWorker(core, "wss://relay.example", (e) => out.push(e));
  await tick();
  const pending = h({ t: "unlock", passphrase: "pw", create: false });
  await h({ t: "lock" }); // arrives while the vault has not approved yet
  core.sessionState("closed", "locked");
  await pending;
  assert.ok(core.calls.some((c) => c[0] === "lock"), "client locked");
  assert.ok(!core.calls.some((c) => c[0] === "connect"), "never connected");
  assert.deepEqual(out.at(-1), { t: "state", state: "unlock" });
  assert.ok(!out.some((e) => e.t === "state" && e.state === "chats"));
});

test("lock_during_linking_then_unlock_can_link_again", async () => {
  const { core, out, h } = await boot({ linked: false });
  await h({ t: "unlock", passphrase: "pw", create: false });
  const first = h({ t: "startLinking", deviceName: "d" });
  await tick();
  core.scan("sgnl://linkdevice?uuid=x&pub_key=y");
  await tick();
  await h({ t: "lock" }); // QR still shown; the old link never settles here
  assert.deepEqual(out.at(-1), { t: "state", state: "unlock" });
  await h({ t: "unlock", passphrase: "pw", create: false });
  assert.deepEqual(out.at(-1), { t: "state", state: "link" });
  const second = h({ t: "startLinking", deviceName: "d" });
  await tick();
  assert.equal(core.calls.filter((c) => c[0] === "startLinking").length, 2, "re-unlock can link");
  assert.deepEqual(out.at(-1), { t: "linkStatus", status: "waiting" });
  // The abandoned link settling late changes nothing for the new one.
  core.links[0].rej(new Error("locked"));
  await first;
  assert.ok(!out.some((e) => e.t === "error"), "stale failure not reported");
  await h({ t: "startLinking", deviceName: "again" });
  assert.equal(core.calls.filter((c) => c[0] === "startLinking").length, 2, "new link still in progress");
  core.links[1].res();
  await second;
  assert.ok(out.some((e) => e.t === "state" && e.state === "chats"));
});

