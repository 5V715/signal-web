// SPDX-License-Identifier: AGPL-3.0-only
import { test } from "node:test";
import assert from "node:assert/strict";
import { startWorker, qrRows, PAGE_SIZE, EMOJI_WRITE_MS } from "../build/worker-logic.js";
import { LIMITS, MAX_ATTACHMENT_BYTES, MAX_SEND_ATTACHMENT_BYTES as MAX_SEND } from "../build/protocol.js";
import * as P from "../build/protocol.js";

const tick = () => new Promise((r) => setTimeout(r, 0));
const conv = { id: "aci:1", kind: "direct", title: "Lena", lastTs: 5, unread: 2, autoKeep: false };
const msg = (over = {}) => ({ id: "a.1", convId: "aci:1", sender: "a", ts: 1, body: "hi", outgoing: false, status: "received", attachments: [], ...over });

function fakeCore({ linked = true, approve = true, sas = "123456", script = true, loadStatus = "null" } = {}) {
  const calls = [];
  let onEvent = null;
  let onUrl = null;
  let finishLink = null;
  const links = [];
  const client = {
    isLinked: async () => linked,
    startLinking: (name, withHistory, historyDays, cb) => { calls.push(["startLinking", name, withHistory, historyDays]); onUrl = cb; return new Promise((res, rej) => { finishLink = { res, rej }; links.push(finishLink); }); },
    connect: async (cb) => { calls.push(["connect"]); onEvent = cb; },
    conversations: async () => JSON.stringify([conv, { bogus: true }]),
    messages: async (c, b, l) => { calls.push(["messages", c, b, l]); return JSON.stringify([msg(), msg({ id: "x", convId: "other" })]); },
    sendText: async (c, t) => { calls.push(["sendText", c, t]); return JSON.stringify({ message: msg({ id: "me.2", outgoing: true, status: "sent", body: t }), syncOk: true, persistError: null }); },
    lock: async () => { calls.push(["lock"]); },
    setPinned: async (c, p) => { calls.push(["setPinned", c, p]); return null; },
    confirmSas: async () => { calls.push(["confirmSas"]); },
    cancelPairing: async () => { calls.push(["cancelPairing"]); },
    free: () => calls.push(["free"]),
    openAttachment: async (m, i) => {
      calls.push(["openAttachment", m, i]);
      return { bytes: Uint8Array.from([1, 2, 3]), contentType: "image/png" };
    },
    keepAttachment: async (m, i) => { calls.push(["keepAttachment", m, i]); },
    unkeepAttachment: async (m, i) => { calls.push(["unkeepAttachment", m, i]); },
    setAutoKeep: async (c, on) => { calls.push(["setAutoKeep", c, on]); },
    refreshGroup: async (c) => { calls.push(["refreshGroup", c]); return "fetched"; },
    theme: "dark",
    getTheme: async () => { calls.push(["getTheme"]); return client.theme; },
    setTheme: async (m) => { calls.push(["setTheme", m]); client.theme = m; },
    notify: false,
    getNotify: async () => { calls.push(["getNotify"]); return client.notify; },
    setNotify: async (on) => { calls.push(["setNotify", on]); client.notify = on; },
    content: "count",
    getNotifyContent: async () => { calls.push(["getNotifyContent"]); return client.content; },
    setNotifyContent: async (c) => { calls.push(["setNotifyContent", c]); client.content = c; },
    emoji: { skinTone: null, recents: [] },
    getEmojiPrefs: async () => { calls.push(["getEmojiPrefs"]); return typeof client.emoji === "string" ? client.emoji : JSON.stringify(client.emoji); },
    useEmoji: async (e) => {
      calls.push(["useEmoji", e]);
      const p = e.codePointAt(0) === 0x1f44d ? "\u{1F44D}" : e; // the fake knows one variant's parent
      client.emoji = { ...client.emoji, recents: [p, ...client.emoji.recents.filter((x) => x !== p)].slice(0, 32) };
      return JSON.stringify(client.emoji);
    },
    setEmojiSkinTone: async (t) => { calls.push(["setEmojiSkinTone", t]); client.emoji = { ...client.emoji, skinTone: t }; return JSON.stringify(client.emoji); },
    updateEmoji: async (uses, tone) => {
      calls.push(["updateEmoji", JSON.parse(uses), tone]);
      for (const e of JSON.parse(uses)) {
        const p = e.codePointAt(0) === 0x1f44d ? "\u{1F44D}" : e;
        client.emoji = { ...client.emoji, recents: [p, ...client.emoji.recents.filter((x) => x !== p)].slice(0, 32) };
      }
      if (tone !== undefined) client.emoji = { ...client.emoji, skinTone: tone };
      return JSON.stringify(client.emoji);
    },
    text: null,
    notificationText: async (c, m, r) => { calls.push(["notificationText", c, m, r]); return typeof client.text === "function" ? client.text(c, m, r) : client.text; },
    skipHistory: async () => { calls.push(["skipHistory"]); },
    stopHistory: async () => { calls.push(["stopHistory"]); },
    status: { running: false, progress: null },
    historyStatus: async () => { calls.push(["historyStatus"]); return JSON.stringify(client.status); },
    markConversationRead: async (c) => { calls.push(["markConversationRead", c]); },
    composing: async (c, hasText) => { calls.push(["composing", c, hasText]); },
    cancelAttachment: (m, i) => { calls.push(["cancelAttachment", m, i]); },
    resetData: async (c) => { calls.push(["resetData", c]); },
    backlog: JSON.stringify({ status: "waitingForServerTime" }),
    mediaBacklog: async () => { calls.push(["mediaBacklog"]); return client.backlog; },
    loadAnswer: JSON.stringify({ status: "started", total: 2, bytesTotal: 300 }),
    loadMedia: async (d, b) => { calls.push(["loadMedia", d, b]); return client.loadAnswer; },
    stopMediaLoad: async () => { calls.push(["stopMediaLoad"]); },
    loadStatus,
    mediaLoadStatus: async () => {
      calls.push(["mediaLoadStatus"]);
      if (client.loadStatus instanceof Error) throw client.loadStatus;
      return client.loadStatus;
    },
  };
  let onState = null;
  let offer = null;
  let onSasCb = null;
  const core = {
    calls, client, links,
    emit: (e) => onEvent(JSON.stringify(e)),
    scan: (url) => onUrl(url),
    finishLink: () => finishLink.res(),
    failLink: (m) => finishLink.rej(new Error(m)),
    sessionState: (s, r) => onState(s, r),
    sasNow: (v) => onSasCb(v),
    // Resolves at once; the session then reports through the callbacks.
    pair: async (relay, origin, name, onOffer, onSas, st) => {
      calls.push(["pair", relay, origin, name]);
      onState = st;
      offer = onOffer;
      onSasCb = onSas;
      if (script) setTimeout(() => {
        st("pairing");
        onOffer("vault-pair:v1:abc");
        // As in the real core: the SAS and awaitingApproval arrive back-to-back.
        onSas(sas);
        st("awaitingApproval");
        setTimeout(() => {
          if (approve) st("active");
          else st("closed", "denied");
        }, 0);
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
  const transfers = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e, transfer) => {
    out.push(e);
    transfers.push(transfer);
  });
  for (let i = 0; i < 4; i++) await tick();
  return { core, out, h, transfers };
}

test("reports_initial_state_and_starts_pairing", async () => {
  // Nothing is stored in the browser: always the pair screen, pairing starts by itself.
  const core = fakeCore({ script: false });
  const out = [];
  startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await tick();
  assert.deepEqual(out, [{ t: "state", state: "pair" }]);
  assert.deepEqual(core.calls[0], ["pair", "wss://relay.example", "https://app.example", "signal-web (browser)"]);
});

test("pair_flow_events_in_order", async () => {
  const { out } = await boot();
  const kinds = out.map((e) => e.t === "pairState" ? "pairState:" + e.state : e.t === "state" ? "state:" + e.state : e.t);
  const at = (k) => kinds.indexOf(k);
  assert.deepEqual(kinds.slice(0, 2), ["state:pair", "pairState:pairing"]);
  assert.ok(at("pairOffer") > 1 && at("pairSas") > 1, "offer and code follow the pairing state");
  assert.ok(at("pairSas") < at("pairState:awaitingApproval"));
  assert.ok(at("pairState:awaitingApproval") < at("state:chats"));
  assert.deepEqual(out.find((e) => e.t === "pairSas"), { t: "pairSas", sas: "123456" });
  const offer = out.find((e) => e.t === "pairOffer");
  assert.equal(offer.size, 21);
  assert.ok(!JSON.stringify(out).includes("vault-pair"), "offer text stays in the worker");
});

test("unlinked_reports_the_pair_screen_only_after_the_lock", async () => {
  // Fix round 3: the pair screen means the keys are gone, so it waits for the core's lock
  // (a lock that hangs is the shell's: it terminates the worker after its grace).
  const { core, out } = await boot();
  let release;
  core.client.lock = () => { core.calls.push(["lock"]); return new Promise((r) => { release = r; }); };
  core.emit({ type: "unlinked" });
  await tick();
  assert.deepEqual(out.slice(-2), [{ t: "unlinked" }, { t: "locking" }]);
  assert.ok(core.calls.some((c) => c[0] === "lock"), "lock requested");
  release();
  await tick();
  assert.deepEqual(out.slice(-2), [{ t: "state", state: "pair" }, { t: "pairState", state: "closed", reason: "locked" }]);
});

test("denied_pairing_is_reported", async () => {
  const { core, out } = await boot({ approve: false });
  assert.deepEqual(out.slice(-2), [
    { t: "state", state: "pair" },
    { t: "pairState", state: "closed", reason: "denied" },
  ]);
  assert.ok(!core.calls.some((c) => c[0] === "connect"));
});

test("vault_session_closing_returns_to_pair", async () => {
  const { core, out, h } = await boot();
  core.sessionState("closed", "terminated: replaced");
  assert.deepEqual(out.slice(-2), [
    { t: "state", state: "pair" },
    { t: "pairState", state: "closed", reason: "terminated" },
  ]);
  assert.ok(!JSON.stringify(out).includes("replaced"), "core reason text is classified, not forwarded");
  await h({ t: "sendText", convId: "aci:1", text: "x" });
  assert.ok(!core.calls.some((c) => c[0] === "sendText"), "session gone: nothing sent");
  assert.ok(core.calls.some((c) => c[0] === "free"));
});

test("wrong_app_close_reason_is_mapped", async () => {
  const { core, out } = await boot({ script: false });
  core.sessionState("pairing");
  core.sessionState("closed", "wrong app");
  assert.deepEqual(out.slice(-2), [
    { t: "state", state: "pair" },
    { t: "pairState", state: "closed", reason: "wrongApp" },
  ]);
  assert.ok(!core.calls.some((c) => c[0] === "connect"));
  // Only the exact core text maps to it.
  for (const r of ["wrong app ", "Wrong app", "wrongApp", "wrong application"]) {
    const b = await boot({ script: false });
    b.core.sessionState("closed", r);
    assert.deepEqual(b.out.at(-1), { t: "pairState", state: "closed", reason: "failed" }, r);
  }
});

test("cancel_rejected_by_the_core_is_ignored", async () => {
  // After Active or Closed the core refuses a cancel; the worker carries on.
  const { core, out, h } = await boot({ script: false });
  core.sessionState("pairing");
  core.sasNow("123456");
  core.sessionState("awaitingApproval");
  core.client.cancelPairing = async () => { core.calls.push(["cancelPairing"]); throw new Error("session is active; use lock"); };
  await h({ t: "cancelPairing" });
  assert.ok(core.calls.some((c) => c[0] === "cancelPairing"));
  assert.ok(!out.some((e) => e.t === "error"), "no error surfaced");
  core.sessionState("active");
  for (let i = 0; i < 4; i++) await tick();
  assert.ok(out.some((e) => e.t === "state" && e.state === "chats"), "the session state decides");
});

test("unknown_close_reasons_are_failed", async () => {
  const { core, out } = await boot();
  core.sessionState("closed", "keepalive timed out");
  assert.deepEqual(out.at(-1), { t: "pairState", state: "closed", reason: "failed" });
});

test("a_session_ended_uncommitted_while_online_closes_as_a_failed_commit", async () => {
  // The core ends a session whose local change was written halfway with the
  // vault's failed-commit reason, after "online" was posted: the worker drops
  // the client and the shell goes back to the pair screen, as for any failed commit.
  const { core, out, h } = await boot();
  assert.ok(out.some((e) => e.t === "connection" && e.state === "online"));
  core.sessionState("closed", "commit failed");
  assert.deepEqual(out.slice(-2), [
    { t: "state", state: "pair" },
    { t: "pairState", state: "closed", reason: "failed" },
  ]);
  const n = core.calls.filter((c) => c[0] !== "free").length;
  await h({ t: "sendText", convId: "aci:1", text: "after" });
  assert.equal(core.calls.filter((c) => c[0] !== "free").length, n, "the dropped client is never called again");
  // Freed once, after the core's callback returned.
  assert.equal(core.calls.filter((c) => c[0] === "free").length, 1);
});

test("retry_pairs_again_with_a_new_offer", async () => {
  const { core, out, h } = await boot({ approve: false });
  const before = out.length;
  const first = h({ t: "pair" });
  await h({ t: "pair" }); // already pairing: ignored
  await first;
  for (let i = 0; i < 4; i++) await tick();
  assert.equal(core.calls.filter((c) => c[0] === "pair").length, 2);
  assert.ok(out.slice(before).some((e) => e.t === "pairOffer"), "new QR");
});

test("invalid_sas_closes_the_session", async () => {
  for (const sas of ["12345", "1234567", "12345a", "１２３４５６", "<b>1</b>", ""]) {
    const { core, out } = await boot({ sas });
    assert.ok(!out.some((e) => e.t === "pairSas"), "never forwarded: " + JSON.stringify(sas));
    assert.ok(core.calls.some((c) => c[0] === "lock"), "session closed");
    assert.ok(!core.calls.some((c) => c[0] === "connect"));
    assert.deepEqual(out.slice(-2), [
      { t: "state", state: "pair" },
      { t: "pairState", state: "closed", reason: "failed" },
    ]);
  }
});

test("connects_and_lists_after_approval", async () => {
  const { core, out } = await boot();
  assert.deepEqual(out.filter((e) => !e.t.startsWith("pair")).slice(1), [
    { t: "state", state: "chats" },
    { t: "themeSetting", setting: "dark" },
    { t: "notifySetting", on: false },
    { t: "notifyContent", content: "count" },
    { t: "emojiPrefs", skinTone: null, recents: [] },
    { t: "connection", state: "connecting" },
    { t: "connection", state: "online" },
    { t: "conversations", items: [conv], complete: true },
  ]);
  core.emit({ type: "messageAdded", message: msg({ body: "<b>x</b>" }) });
  assert.deepEqual(out.slice(-2), [
    { t: "messages", convId: "aci:1", items: [msg({ body: "<b>x</b>" })], append: true },
    { t: "incoming", convId: "aci:1", msgId: "a.1" },
  ]);
  core.emit({ type: "identityChanged", convId: "aci:1" });
  assert.deepEqual(out.at(-1), { t: "identityChanged", convId: "aci:1" });
  const n = out.length;
  core.emit({ type: "decryptionError", sender: null });
  core.emit({ type: "messageAdded", message: { evil: 1 } });
  assert.equal(out.length, n, "invalid/unshown events produce nothing");
});

test("invalid_commands_are_dropped", async () => {
  const { core, h } = await boot();
  const n = core.calls.length;
  for (const bad of [null, { t: "unlock", passphrase: "pw", create: false }, { t: "submitPassphrase", value: "pw" }, { t: "lock", x: 1 }.x]) await h(bad);
  assert.equal(core.calls.length, n);
});

test("messages_and_send", async () => {
  const { core, out, h } = await boot();
  await h({ t: "openConversation", convId: "aci:1" });
  assert.deepEqual(core.calls.at(-1).slice(0, 2), ["messages", "aci:1"]);
  assert.ok(Number.isNaN(core.calls.at(-1)[2]), "newest page");
  assert.equal(core.calls.at(-1)[3], PAGE_SIZE);
  assert.deepEqual(out.at(-1), { t: "messages", convId: "aci:1", items: [msg()], append: true, first: true }, "foreign conv filtered");
  await h({ t: "loadMore", convId: "aci:1", before: 1 });
  assert.deepEqual(core.calls.at(-1), ["messages", "aci:1", 1, PAGE_SIZE]);
  assert.equal(out.at(-1).append, false);
  await h({ t: "sendText", convId: "aci:1", text: "yo" });
  assert.deepEqual(out.at(-1).items[0].body, "yo");
});

test("oversized_body_is_truncated_not_dropped", async () => {
  const { core, out } = await boot();
  core.emit({ type: "messageAdded", message: msg({ body: "a".repeat(LIMITS.body + 10) }) });
  assert.equal(out.findLast((e) => e.t === "messages").items[0].body.length, LIMITS.body);
});

test("linking_shows_qr_then_chats", async () => {
  const { core, out, h } = await boot({ linked: false });
  assert.deepEqual(out.slice(-5), [{ t: "state", state: "link" }, { t: "themeSetting", setting: "dark" }, { t: "notifySetting", on: false }, { t: "notifyContent", content: "count" }, { t: "emojiPrefs", skinTone: null, recents: [] }]);
  const p = h({ t: "startLinking", deviceName: "signal-web (Test)", withHistory: false, historyDays: 45 });
  await tick();
  assert.deepEqual(core.calls.at(-1), ["startLinking", "signal-web (Test)", false, 45]);
  assert.deepEqual(out.at(-1), { t: "linkStatus", status: "waiting" });
  core.scan("sgnl://linkdevice?uuid=x&pub_key=y");
  await tick();
  const qr = out.at(-1);
  assert.equal(qr.t, "qr");
  assert.equal(qr.size, 21);
  assert.equal(qr.modules.length, 21);
  assert.equal(qr.modules[0][1], true);
  assert.ok(!JSON.stringify(out).includes("sgnl://"), "link URL stays in the worker");
  await h({ t: "startLinking", deviceName: "again", withHistory: false, historyDays: 45 }); // concurrent: ignored
  assert.equal(core.calls.filter((c) => c[0] === "startLinking").length, 1);
  core.finishLink();
  await p;
  assert.ok(out.some((e) => e.t === "state" && e.state === "chats"));
});

test("linking_failure_is_reported", async () => {
  const { core, out, h } = await boot({ linked: false });
  const p = h({ t: "startLinking", deviceName: "d", withHistory: false, historyDays: 45 });
  await tick();
  core.failLink("timeout");
  await p;
  assert.deepEqual(out.slice(-2), [
    { t: "linkStatus", status: "error" },
    { t: "error", where: "link", code: "failed", message: "timeout" },
  ]);
});

test("lock_closes_the_vault_session", async () => {
  const { core, out, h } = await boot();
  await h({ t: "lock" });
  assert.deepEqual(core.calls.slice(-2), [["lock"], ["free"]]);
  assert.deepEqual(out.slice(-2), [
    { t: "state", state: "pair" },
    { t: "pairState", state: "closed", reason: "locked" },
  ]);
  await h({ t: "sendText", convId: "aci:1", text: "x" });
  assert.ok(!core.calls.some((c) => c[0] === "sendText"), "locked: nothing sent");
});

test("unlinked_locks_the_session_and_returns_to_pair", async () => {
  const { core, out } = await boot();
  core.emit({ type: "unlinked" });
  await tick();
  assert.ok(core.calls.some((c) => c[0] === "lock"), "vault session closed");
  assert.deepEqual(out.slice(-4), [
    { t: "unlinked" },
    { t: "locking" },
    { t: "state", state: "pair" },
    { t: "pairState", state: "closed", reason: "locked" },
  ]);
});

test("sas_decision_reaches_the_pairing_client", async () => {
  const { core, h } = await boot({ script: false });
  await h({ t: "confirmSas" });
  await h({ t: "cancelPairing" });
  assert.deepEqual(core.calls.filter((c) => c[0] === "confirmSas" || c[0] === "cancelPairing"),
    [["confirmSas"], ["cancelPairing"]]);
});

test("sas_decision_without_a_pairing_is_ignored", async () => {
  const { core, h } = await boot();
  for (let i = 0; i < 4; i++) await tick();
  // Active and online: the decision no longer applies.
  await h({ t: "confirmSas" });
  await h({ t: "cancelPairing" });
  assert.ok(!core.calls.some((c) => c[0] === "confirmSas" || c[0] === "cancelPairing"));
});

test("qr_rows_shape", () => {
  assert.deepEqual(qrRows(2, Uint8Array.of(1, 0, 0, 1)), [[true, false], [false, true]]);
  assert.throws(() => qrRows(3, Uint8Array.of(1)));
});

test("lock_during_pairing_cancels_it", async () => {
  const core = fakeCore();
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await h({ t: "lock" }); // arrives while the vault has not approved yet
  await tick();
  assert.ok(core.calls.some((c) => c[0] === "lock"), "client locked");
  assert.ok(!core.calls.some((c) => c[0] === "connect"), "never connected");
  assert.deepEqual(out.at(-1), { t: "pairState", state: "closed", reason: "locked" });
  assert.ok(!out.some((e) => e.t === "state" && e.state === "chats"));
});

test("lock_during_linking_then_retry_can_link_again", async () => {
  const { core, out, h } = await boot({ linked: false });
  const first = h({ t: "startLinking", deviceName: "d", withHistory: false, historyDays: 45 });
  await tick();
  core.scan("sgnl://linkdevice?uuid=x&pub_key=y");
  await tick();
  await h({ t: "lock" }); // QR still shown; the old link never settles here
  assert.deepEqual(out.at(-1), { t: "pairState", state: "closed", reason: "locked" });
  await h({ t: "pair" });
  for (let i = 0; i < 4; i++) await tick();
  assert.deepEqual(out.slice(-5), [{ t: "state", state: "link" }, { t: "themeSetting", setting: "dark" }, { t: "notifySetting", on: false }, { t: "notifyContent", content: "count" }, { t: "emojiPrefs", skinTone: null, recents: [] }]);
  const second = h({ t: "startLinking", deviceName: "d", withHistory: false, historyDays: 45 });
  await tick();
  assert.equal(core.calls.filter((c) => c[0] === "startLinking").length, 2, "re-pair can link");
  assert.deepEqual(out.at(-1), { t: "linkStatus", status: "waiting" });
  // The abandoned link settling late changes nothing for the new one.
  core.links[0].rej(new Error("locked"));
  await first;
  assert.ok(!out.some((e) => e.t === "error"), "stale failure not reported");
  await h({ t: "startLinking", deviceName: "again", withHistory: false, historyDays: 45 });
  assert.equal(core.calls.filter((c) => c[0] === "startLinking").length, 2, "new link still in progress");
  core.links[1].res();
  await second;
  assert.ok(out.some((e) => e.t === "state" && e.state === "chats"));
});

test("worker forwards openAttachment and transfers the buffer", async () => {
  const { core, out, h, transfers } = await boot();
  // A view on part of a larger buffer: only its own bytes cross, in an exact-length buffer.
  const backing = new Uint8Array([9, 9, 1, 2, 3, 9]);
  core.client.openAttachment = async (m, i) => {
    core.calls.push(["openAttachment", m, i]);
    return { bytes: backing.subarray(2, 5), contentType: "image/jpeg" };
  };
  await h({ t: "openAttachment", msgId: "a.1", index: 2, purpose: "save", seq: 7 });
  assert.deepEqual(core.calls.at(-1), ["openAttachment", "a.1", 2]);
  const e = out.at(-1);
  assert.deepEqual({ ...e, bytes: [...new Uint8Array(e.bytes)] },
    { t: "attachment", msgId: "a.1", index: 2, contentType: "image/jpeg", purpose: "save", seq: 7, bytes: [1, 2, 3] });
  assert.ok(e.bytes instanceof ArrayBuffer);
  assert.equal(e.bytes.byteLength, 3);
  assert.deepEqual(transfers.at(-1), [e.bytes], "the buffer is in the transfer list");
  assert.ok(e.bytes !== backing.buffer, "the backing buffer (wasm memory) is never transferred");
  assert.deepEqual([...backing], [9, 9, 1, 2, 3, 9], "the source is never written to");

  // A SharedArrayBuffer is copied into a plain ArrayBuffer (and left alone).
  const shared = new Uint8Array(new SharedArrayBuffer(2));
  shared.set([7, 8]);
  core.client.openAttachment = async () => ({ bytes: shared, contentType: "image/png" });
  await h({ t: "openAttachment", msgId: "a.1", index: 1, purpose: "view", seq: 7 });
  assert.ok(out.at(-1).bytes instanceof ArrayBuffer);
  assert.deepEqual([...new Uint8Array(out.at(-1).bytes)], [7, 8]);
  assert.deepEqual([...shared], [7, 8]);

  // A view covering its whole buffer is transferred as is (no copy).
  const whole = Uint8Array.from([4, 5]);
  core.client.openAttachment = async () => ({ bytes: whole, contentType: "image/png" });
  await h({ t: "openAttachment", msgId: "a.1", index: 0, purpose: "view", seq: 7 });
  assert.equal(out.at(-1).bytes, whole.buffer);
  assert.equal(out.at(-1).purpose, "view");
  assert.deepEqual(transfers.at(-1), [whole.buffer]);
  // Events without bytes carry no transfer list.
  out.forEach((ev, i) => {
    if (ev.t === "attachment") assert.deepEqual(transfers[i], [ev.bytes]);
    else assert.equal(transfers[i], undefined, ev.t);
  });
});

test("attachment_errors_are_mapped_to_codes", async () => {
  const { core, out, h } = await boot();
  for (const code of ["gone", "network", "damaged", "tooLarge", "notFound"]) {
    core.client.openAttachment = async () => { throw new Error(code); };
    await h({ t: "openAttachment", msgId: "a.1", index: 1, purpose: "view", seq: 7 });
    assert.deepEqual(out.at(-1), { t: "attachmentError", msgId: "a.1", index: 1, code, purpose: "view", seq: 7 });
  }
  // Core text that is not a code never crosses: a generic, retryable code.
  core.client.openAttachment = async () => { throw new Error("<b>panicked at src/x.rs</b>"); };
  await h({ t: "openAttachment", msgId: "a.1", index: 1, purpose: "view", seq: 7 });
  assert.deepEqual(out.at(-1), { t: "attachmentError", msgId: "a.1", index: 1, code: "network", purpose: "view", seq: 7 });
  // Malformed results from the core.
  for (const r of [null, { bytes: [1, 2], contentType: "image/png" }, { bytes: new Uint8Array(1) },
    { bytes: new Uint8Array(1), contentType: 5 }]) {
    core.client.openAttachment = async () => r;
    await h({ t: "openAttachment", msgId: "a.1", index: 1, purpose: "view", seq: 7 });
    assert.deepEqual(out.at(-1), { t: "attachmentError", msgId: "a.1", index: 1, code: "damaged", purpose: "view", seq: 7 }, JSON.stringify(r));
  }
  core.client.openAttachment = async () => ({ bytes: new Uint8Array(MAX_ATTACHMENT_BYTES + 1), contentType: "image/png" });
  await h({ t: "openAttachment", msgId: "a.1", index: 1, purpose: "view", seq: 7 });
  assert.deepEqual(out.at(-1), { t: "attachmentError", msgId: "a.1", index: 1, code: "tooLarge", purpose: "view", seq: 7 });
  // An overlong content type is not a reason to fail: it is replaced.
  core.client.openAttachment = async () => ({ bytes: new Uint8Array(1), contentType: "x".repeat(300) });
  await h({ t: "openAttachment", msgId: "a.1", index: 1, purpose: "view", seq: 7 });
  assert.equal(out.at(-1).contentType, "application/octet-stream");
});

test("keep_unkeep_and_auto_keep_are_forwarded", async () => {
  const { core, out, h } = await boot();
  const n = out.length;
  await h({ t: "keepAttachment", msgId: "a.1", index: 0 });
  await h({ t: "unkeepAttachment", msgId: "a.1", index: 3 });
  await h({ t: "setAutoKeep", convId: "aci:1", on: true });
  assert.deepEqual(core.calls.slice(-3), [["keepAttachment", "a.1", 0], ["unkeepAttachment", "a.1", 3], ["setAutoKeep", "aci:1", true]]);
  // Success is reported by the core's update events; keepDone only ends the shell's count.
  assert.deepEqual(out.slice(n), [{ t: "keepDone", msgId: "a.1", index: 0 }, { t: "keepDone", msgId: "a.1", index: 3 }]);
  core.client.keepAttachment = async () => { throw new Error("capReached"); };
  await h({ t: "keepAttachment", msgId: "a.1", index: 0 });
  assert.deepEqual(out.slice(-2), [{ t: "attachmentError", msgId: "a.1", index: 0, code: "capReached" }, { t: "keepDone", msgId: "a.1", index: 0 }]);
  core.client.unkeepAttachment = async () => { throw new Error("notFound"); };
  await h({ t: "unkeepAttachment", msgId: "a.1", index: 0 });
  assert.deepEqual(out.slice(-2), [{ t: "attachmentError", msgId: "a.1", index: 0, code: "notFound" }, { t: "keepDone", msgId: "a.1", index: 0 }]);
  core.client.setAutoKeep = async () => { throw new Error("notFound"); };
  await h({ t: "setAutoKeep", convId: "aci:1", on: false });
  assert.equal(out.at(-1).t, "error");
  assert.equal(out.at(-1).where, "core");
  core.emit({ type: "keepCapReached", extra: 1 });
  assert.deepEqual(out.at(-1), { t: "keepCapReached" });
});

test("attachment_results_after_lock_are_dropped", async () => {
  const { core, out, h } = await boot();
  let finish;
  core.client.openAttachment = () => new Promise((res) => { finish = res; });
  const p = h({ t: "openAttachment", msgId: "a.1", index: 0, purpose: "view", seq: 7 });
  await h({ t: "lock" });
  const n = out.length;
  finish({ bytes: new Uint8Array(2), contentType: "image/png" });
  await p;
  assert.equal(out.length, n, "bytes of a closed session are not posted");
  // No session: the request is answered, so the shell frees its slot.
  for (const t of ["openAttachment", "keepAttachment", "unkeepAttachment"]) {
    await h({ t, msgId: "a.1", index: 0, purpose: "view", seq: 7 });
    const tag = t === "openAttachment" ? { purpose: "view", seq: 7 } : {};
    const err = { t: "attachmentError", msgId: "a.1", index: 0, code: "network", ...tag };
    if (t === "openAttachment") assert.deepEqual(out.at(-1), err, t);
    else assert.deepEqual(out.slice(-2), [err, { t: "keepDone", msgId: "a.1", index: 0 }], t);
  }
  assert.equal(out.length, n + 5);
});

test("theme_setting_is_read_after_unlock_and_stored_on_request", async () => {
  const core = fakeCore();
  core.client.theme = "light";
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  for (let i = 0; i < 6; i++) await tick();
  const chats = out.findIndex((e) => e.t === "state" && e.state === "chats");
  const theme = out.findIndex((e) => e.t === "themeSetting");
  assert.ok(chats >= 0 && theme > chats, "the setting follows the unlocked screen");
  assert.deepEqual(out[theme], { t: "themeSetting", setting: "light" });

  await h({ t: "setTheme", mode: "dark" });
  assert.deepEqual(core.calls.at(-1), ["setTheme", "dark"]);
  assert.deepEqual(out.at(-1), { t: "themeSetting", setting: "dark" });

  // A failed write: an error, and the setting still in force is reported again.
  core.client.setTheme = async () => { throw new Error("vault write failed"); };
  await h({ t: "setTheme", mode: "light" });
  assert.equal(out.at(-2).t, "error");
  assert.deepEqual(out.at(-1), { t: "themeSetting", setting: "dark" });

  // Locked: nothing to store.
  await h({ t: "lock" });
  const n = out.length;
  const calls = core.calls.length;
  await h({ t: "setTheme", mode: "dark" });
  assert.equal(out.length, n);
  assert.equal(core.calls.length, calls);
});

test("theme_setting_on_the_link_screen_and_unreadable_record", async () => {
  const core = fakeCore({ linked: false });
  core.client.getTheme = async () => { throw new Error("theme record: unknown record version 2"); };
  const out = [];
  startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  for (let i = 0; i < 6; i++) await tick();
  const link = out.findIndex((e) => e.t === "state" && e.state === "link");
  assert.ok(link >= 0);
  assert.deepEqual(out.slice(link + 1), [{ t: "themeSetting", setting: "dark" }, { t: "notifySetting", on: false }, { t: "notifyContent", content: "count" }, { t: "emojiPrefs", skinTone: null, recents: [] }], "unreadable: dark");
});

test("stored system reads as dark", async () => {
  // A core from an earlier build (or any unexpected string) reports "system": dark.
  for (const stored of ["system", "sepia", "", null]) {
    const core = fakeCore();
    core.client.theme = stored;
    const out = [];
    startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
    for (let i = 0; i < 6; i++) await tick();
    assert.deepEqual(out.filter((e) => e.t === "themeSetting"), [{ t: "themeSetting", setting: "dark" }], String(stored));
  }
});

test("stored theme is known before the unlocked screen is posted", async () => {
  const core = fakeCore();
  core.client.theme = "light";
  const out = [];
  startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  for (let i = 0; i < 6; i++) await tick();
  const chats = out.findIndex((e) => e.t === "state" && e.state === "chats");
  assert.deepEqual(out.slice(chats, chats + 2), [{ t: "state", state: "chats" }, { t: "themeSetting", setting: "light" }],
    "back to back: no frame with the wrong theme");
  assert.ok(core.calls.findIndex((c) => c[0] === "getTheme") < core.calls.findIndex((c) => c[0] === "connect"));
});

test("a late theme read never overwrites a completed setTheme; lock resets the setting", async () => {
  const core = fakeCore();
  let finishRead;
  core.client.getTheme = () => new Promise((res) => { finishRead = res; });
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  for (let i = 0; i < 6; i++) await tick();
  assert.ok(finishRead, "the read is pending");
  assert.ok(!out.some((e) => e.t === "state" && e.state === "chats"), "no screen before the setting is known");
  await h({ t: "setTheme", mode: "light" });
  assert.deepEqual(out.at(-1), { t: "themeSetting", setting: "light" });
  finishRead("dark"); // read before the write landed
  for (let i = 0; i < 4; i++) await tick();
  const settings = out.filter((e) => e.t === "themeSetting").map((e) => e.setting);
  assert.deepEqual(settings, ["light", "light"], "the stale read is ignored");

  // Lock, pair again: the old session's setting is gone.
  await h({ t: "lock" });
  let finishRead2;
  core.client.getTheme = () => new Promise((res) => { finishRead2 = res; });
  core.client.setTheme = async () => { throw new Error("vault write failed"); };
  const paired = h({ t: "pair" }); // settles once the session is online
  for (let i = 0; i < 6; i++) await tick();
  assert.ok(finishRead2, "second session reading");
  await h({ t: "setTheme", mode: "dark" });
  assert.deepEqual(out.at(-1), { t: "themeSetting", setting: "dark" }, "not the previous session's light");
  finishRead2("light");
  await paired;
});

test("notify_setting_posted_after_unlock", async () => {
  const core = fakeCore();
  core.client.notify = true;
  const out = [];
  startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  for (let i = 0; i < 6; i++) await tick();
  const chats = out.findIndex((e) => e.t === "state" && e.state === "chats");
  assert.deepEqual(out.slice(chats, chats + 3), [
    { t: "state", state: "chats" },
    { t: "themeSetting", setting: "dark" },
    { t: "notifySetting", on: true },
  ], "right after the screen, alongside the theme");
  assert.equal(out.filter((e) => e.t === "notifySetting").length, 1);
  assert.ok(core.calls.findIndex((c) => c[0] === "getNotify") < core.calls.findIndex((c) => c[0] === "connect"));
});

test("notify_setting_unreadable_or_not_a_bool_reads_as_off", async () => {
  for (const stored of ["unreadable", "true", 1, null, undefined]) {
    const core = fakeCore();
    core.client.getNotify = async () => { if (stored === "unreadable") throw new Error("notify record: unknown record version 2"); return stored; };
    const out = [];
    startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
    for (let i = 0; i < 6; i++) await tick();
    assert.deepEqual(out.filter((e) => e.t === "notifySetting"), [{ t: "notifySetting", on: false }], String(stored));
  }
});

test("set_notify_stores_and_reports", async () => {
  const core = fakeCore();
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  for (let i = 0; i < 6; i++) await tick();
  await h({ t: "setNotify", on: true });
  assert.deepEqual(core.calls.at(-1), ["setNotify", true]);
  assert.deepEqual(out.at(-1), { t: "notifySetting", on: true });
  await h({ t: "setNotify", on: false });
  assert.deepEqual(core.calls.at(-1), ["setNotify", false]);
  assert.deepEqual(out.at(-1), { t: "notifySetting", on: false });

  // Locked: nothing to store, nothing reported.
  await h({ t: "lock" });
  const n = out.length;
  const calls = core.calls.length;
  await h({ t: "setNotify", on: true });
  assert.equal(out.length, n);
  assert.equal(core.calls.length, calls);
});

test("failed_set_notify_reports_stored_value", async () => {
  const core = fakeCore();
  core.client.notify = true;
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  for (let i = 0; i < 6; i++) await tick();
  core.client.setNotify = async () => { throw new Error("vault write failed"); };
  await h({ t: "setNotify", on: false });
  assert.equal(out.at(-2).t, "error");
  assert.deepEqual(out.at(-1), { t: "notifySetting", on: true }, "the stored value, not the request");
});

test("stale_notify_read_does_not_overwrite_newer_set", async () => {
  const core = fakeCore();
  let finishRead;
  core.client.getNotify = () => new Promise((res) => { finishRead = res; });
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  for (let i = 0; i < 6; i++) await tick();
  assert.ok(finishRead, "the read is pending");
  assert.ok(!out.some((e) => e.t === "state" && e.state === "chats"), "no screen before the setting is known");
  await h({ t: "setNotify", on: true });
  assert.deepEqual(out.at(-1), { t: "notifySetting", on: true });
  finishRead(false); // read before the write landed
  for (let i = 0; i < 4; i++) await tick();
  assert.deepEqual(out.filter((e) => e.t === "notifySetting").map((e) => e.on), [true, true], "the stale read is ignored");

  // Lock, pair again: the old session's setting is gone, even after a failed write.
  await h({ t: "lock" });
  let finishRead2;
  core.client.getNotify = () => new Promise((res) => { finishRead2 = res; });
  core.client.setNotify = async () => { throw new Error("vault write failed"); };
  const paired = h({ t: "pair" });
  for (let i = 0; i < 6; i++) await tick();
  assert.ok(finishRead2, "second session reading");
  await h({ t: "setNotify", on: false });
  assert.deepEqual(out.at(-1), { t: "notifySetting", on: false }, "not the previous session's on");
  finishRead2(true);
  await paired;
});

test("history_progress_and_message_removed_are_forwarded_with_fixed_fields", async () => {
  const { core, out } = await boot();
  core.emit({ type: "historyProgress", phase: "downloading", done: 1048576, total: 0, detail: null });
  assert.deepEqual(out.at(-1), { t: "historyProgress", phase: "downloading", done: 1048576, total: 0, detail: null });
  core.emit({ type: "historyProgress", phase: "failed", done: 0, total: 0, detail: "unverified" });
  assert.deepEqual(out.at(-1), { t: "historyProgress", phase: "failed", done: 0, total: 0, detail: "unverified" });
  core.emit({ type: "historyProgress", phase: "done", done: 5, total: 6, detail: null, older: 1234 });
  assert.deepEqual(out.at(-1), { t: "historyProgress", phase: "done", done: 5, total: 6, detail: null, older: 1234 });
  core.emit({ type: "historyProgress", phase: "done", done: 5, total: 6, detail: null });
  assert.deepEqual(out.at(-1), { t: "historyProgress", phase: "done", done: 5, total: 6, detail: null });
  core.emit({ type: "messageRemoved", convId: "aci:1", messageId: "a.1" });
  assert.deepEqual(out.at(-1), { t: "messageRemoved", convId: "aci:1", messageId: "a.1" });
  const n = out.length;
  for (const bad of [
    { type: "historyProgress", phase: "done", done: 1, total: 1, detail: "<b>free text</b>" },
    { type: "historyProgress", phase: "exploded", done: 1, total: 1, detail: null },
    { type: "historyProgress", phase: "done", done: -1, total: 1, detail: null },
    { type: "historyProgress", phase: "done", done: 1, total: 1, detail: null, older: 0 },
    { type: "historyProgress", phase: "importing", done: 1, total: 1, detail: null, older: 2 },
    { type: "messageRemoved", convId: "aci:1" },
  ]) core.emit(bad);
  assert.equal(out.length, n, "malformed core events never cross");
});

test("linking_passes_the_history_choice", async () => {
  const { core, h } = await boot({ linked: false });
  void h({ t: "startLinking", deviceName: "d", withHistory: true, historyDays: 45 });
  await tick();
  assert.deepEqual(core.calls.filter((c) => c[0] === "startLinking").at(-1), ["startLinking", "d", true, 45]);
});

for (const historyDays of [7, 365, null]) {
  test(`linking_passes_the_history_window_${historyDays}_in_third_position`, async () => {
    const { core, h } = await boot({ linked: false });
    void h({ t: "startLinking", deviceName: "d", withHistory: true, historyDays });
    await tick();
    assert.deepEqual(core.calls.filter((c) => c[0] === "startLinking").at(-1), ["startLinking", "d", true, historyDays]);
  });
}

test("skip_and_stop_report_their_outcome_and_a_failed_skip_is_not_assumed", async () => {
  const { core, out, h } = await boot();
  await h({ t: "skipHistory" });
  assert.deepEqual(out.at(-1), { t: "historyAction", action: "skip", ok: true });
  core.client.skipHistory = async () => { throw new Error("locked"); };
  await h({ t: "skipHistory" });
  assert.deepEqual(out.at(-1), { t: "historyAction", action: "skip", ok: false });
  await h({ t: "stopHistory" });
  assert.deepEqual(out.at(-1), { t: "historyAction", action: "stop", ok: true });
  core.client.stopHistory = async () => { throw new Error("locked"); };
  await h({ t: "stopHistory" });
  assert.deepEqual(out.at(-1), { t: "historyAction", action: "stop", ok: false });
  assert.ok(!out.some((e) => e.t === "historyHalted"));
});

test("a_refused_skip_that_ended_the_transfer_reports_it_halted", async () => {
  const { core, out, h } = await boot();
  const progress = (phase) => ({ phase, done: 0, total: 0, detail: null });
  core.client.skipHistory = async () => { throw new Error("history: only the wait for the phone can be skipped"); };
  // The skip ended the wait just as the download began: nothing runs any more.
  core.client.status = { running: false, progress: progress("downloading") };
  let n = out.length;
  await h({ t: "skipHistory" });
  assert.deepEqual(out.slice(n), [{ t: "historyAction", action: "skip", ok: false }, { t: "historyHalted" }]);
  // Still running (refused up front): its phase stands, no halt.
  for (const [status, why] of [
    [{ running: true, progress: progress("downloading") }, "running"],
    [{ running: false, progress: progress("failed") }, "paused, not past the wait"],
    [{ running: false, progress: progress("waiting") }, "waiting"],
    [{ running: false, progress: null }, "nothing yet"],
    [{ running: false, progress: { ...progress("importing"), extra: 1 } }, "malformed"],
    ["not json", "unreadable"],
  ]) {
    core.client.status = status;
    if (status === "not json") core.client.historyStatus = async () => "{";
    n = out.length;
    await h({ t: "skipHistory" });
    assert.deepEqual(out.slice(n), [{ t: "historyAction", action: "skip", ok: false }], why);
  }
  core.client.historyStatus = async () => { throw new Error("locked"); };
  n = out.length;
  await h({ t: "skipHistory" });
  assert.deepEqual(out.slice(n), [{ t: "historyAction", action: "skip", ok: false }], "status rejected");
  // A successful skip never asks.
  core.client.skipHistory = async () => {};
  const asked = core.calls.filter((c) => c[0] === "historyStatus").length;
  await h({ t: "skipHistory" });
  assert.equal(core.calls.filter((c) => c[0] === "historyStatus").length, asked);
});

test("mark_read_and_cancel_reach_the_core", async () => {
  const { core, h } = await boot();
  await h({ t: "markRead", convId: "aci:1" });
  assert.deepEqual(core.calls.at(-1), ["markConversationRead", "aci:1"]);
  core.client.markConversationRead = async () => { throw new Error("offline"); };
  await h({ t: "markRead", convId: "aci:1" }); // best effort: no throw, no error event
  await h({ t: "cancelAttachment", msgId: "a.1", index: 2 });
  assert.deepEqual(core.calls.at(-1), ["cancelAttachment", "a.1", 2]);
  // Strict commands: extra fields are refused.
  const n = core.calls.length;
  await h({ t: "markRead", convId: "aci:1", extra: 1 });
  await h({ t: "cancelAttachment", msgId: "a.1", index: 2, purpose: "view", seq: 7 });
  assert.equal(core.calls.length, n);
});

test("unavailable_and_cancelled_attachment_codes_cross", async () => {
  const { core, out, h } = await boot();
  for (const code of ["unavailable", "cancelled"]) {
    core.client.openAttachment = async () => { throw new Error(code); };
    await h({ t: "openAttachment", msgId: "a.1", index: 0, purpose: "view", seq: 7 });
    assert.deepEqual(out.at(-1), { t: "attachmentError", msgId: "a.1", index: 0, code, purpose: "view", seq: 7 });
    core.client.keepAttachment = async () => { throw new Error(code); };
    await h({ t: "keepAttachment", msgId: "a.1", index: 0 });
    assert.deepEqual(out.at(-2), { t: "attachmentError", msgId: "a.1", index: 0, code });
  }
});

test("reset_needs_the_exact_text_reports_the_outcome_and_ends_the_session", async () => {
  const { core, out, h } = await boot();
  await h({ t: "resetData", confirm: "reset" });
  await h({ t: "resetData" });
  assert.ok(!core.calls.some((c) => c[0] === "resetData"), "only the exact confirmation reaches the core");
  await h({ t: "resetData", confirm: "RESET" });
  assert.deepEqual(core.calls.filter((c) => c[0] === "resetData"), [["resetData", "RESET"]]);
  const i = out.findIndex((e) => e.t === "reset");
  assert.deepEqual(out[i], { t: "reset", ok: true });
  assert.deepEqual(out.slice(i + 1, i + 4), [{ t: "locking" }, { t: "state", state: "pair" }, { t: "pairState", state: "closed", reason: "locked" }]);
  assert.ok(core.calls.some((c) => c[0] === "lock"));

  const b = await boot();
  b.core.client.resetData = async () => { throw new Error("vault: write failed"); };
  await b.h({ t: "resetData", confirm: "RESET" });
  assert.ok(b.out.some((e) => e.t === "reset" && e.ok === false));
  assert.deepEqual(b.out.at(-1), { t: "pairState", state: "closed", reason: "locked" });
});

test("history_imported_refreshes_the_open_conversation_only", async () => {
  const { core, out, h } = await boot();
  await h({ t: "openConversation", convId: "aci:1" });
  const reads = () => core.calls.filter((c) => c[0] === "messages");
  assert.equal(reads().length, 1);
  const n = out.length;
  // Another conversation's batch: nothing to reload, nothing posted.
  core.emit({ type: "historyImported", convIds: ["aci:2"] });
  for (let i = 0; i < 3; i++) await tick();
  assert.equal(reads().length, 1);
  assert.equal(out.length, n, "historyImported itself never crosses");
  // The open one: its latest page again, merged as older history (no jump).
  core.emit({ type: "historyImported", convIds: ["aci:2", "aci:1"] });
  for (let i = 0; i < 3; i++) await tick();
  assert.deepEqual(reads().at(-1), ["messages", "aci:1", Number.NaN, PAGE_SIZE]);
  assert.deepEqual(out.slice(n), [{ t: "messages", convId: "aci:1", items: [msg()], append: false }]);
  // Malformed events reload nothing.
  for (const bad of [
    { type: "historyImported", convIds: "aci:1" },
    { type: "historyImported", convIds: ["aci:1"], extra: 1 },
    { type: "historyImported", convIds: [7] },
  ]) core.emit(bad);
  for (let i = 0; i < 3; i++) await tick();
  assert.equal(reads().length, 2);
  // After a lock nothing is open any more.
  await h({ t: "lock" });
  core.emit({ type: "historyImported", convIds: ["aci:1"] });
  for (let i = 0; i < 3; i++) await tick();
  assert.equal(reads().length, 2);
});

test("close_conversation_stops_reloads_of_the_closed_chat", async () => {
  const { core, out, h } = await boot();
  await h({ t: "openConversation", convId: "aci:1" });
  const reads = () => core.calls.filter((c) => c[0] === "messages");
  assert.equal(reads().length, 1);
  const n = out.length;
  await h({ t: "closeConversation" });
  assert.equal(out.length, n, "closing posts nothing");
  core.emit({ type: "historyImported", convIds: ["aci:1"] });
  for (let i = 0; i < 3; i++) await tick();
  assert.equal(reads().length, 1, "the closed chat is not reloaded");
  // Opened again: reloaded as before.
  await h({ t: "openConversation", convId: "aci:1" });
  core.emit({ type: "historyImported", convIds: ["aci:1"] });
  for (let i = 0; i < 3; i++) await tick();
  assert.equal(reads().length, 3);
});

test("history_imported_conversations_arrive_as_conversations", async () => {
  const { core, out } = await boot();
  const fresh = { id: "aci:new", kind: "direct", title: "Imported", lastTs: 9, unread: 1, autoKeep: false };
  const n = out.length;
  core.emit({ type: "conversationUpdated", conversation: fresh });
  await Promise.resolve(); // posted at the latest in a microtask
  assert.deepEqual(out.slice(n), [{ t: "conversations", items: [fresh] }]);
});

test("an_import_batch_posts_its_conversations_once_with_the_final_state", async () => {
  const { core, out, h } = await boot();
  await h({ t: "openConversation", convId: "aci:1" });
  const c = (id, over = {}) => ({ id, kind: "direct", title: id, lastTs: 1, unread: 0, autoKeep: false, ...over });
  const n = out.length;
  // As the core emits a batch: the updates back to back, then historyImported.
  for (let i = 0; i < 150; i++) core.emit({ type: "conversationUpdated", conversation: c(`aci:${i}`) });
  core.emit({ type: "conversationUpdated", conversation: c("aci:7", { title: "newer", lastTs: 9 }) });
  core.emit({ type: "historyImported", convIds: ["aci:1"] });
  const posts = out.slice(n).filter((e) => e.t === "conversations");
  assert.equal(posts.length, 1, "one post for the batch");
  const items = posts[0].items;
  assert.equal(items.length, 150, "every touched conversation");
  assert.deepEqual(items.find((x) => x.id === "aci:7"), c("aci:7", { title: "newer", lastTs: 9 }), "its final state");
  for (let i = 0; i < 3; i++) await tick();
  // The open conversation's reload comes after the list.
  const after = out.slice(n);
  assert.ok(after.findIndex((e) => e.t === "messages") > after.findIndex((e) => e.t === "conversations"));
  assert.equal(after.filter((e) => e.t === "conversations").length, 1, "nothing posted twice");
});

test("pending_conversation_updates_go_out_before_anything_else", async () => {
  const { core, out } = await boot();
  const n = out.length;
  core.emit({ type: "conversationUpdated", conversation: conv });
  core.emit({ type: "messageAdded", message: msg() });
  core.emit({ type: "conversationUpdated", conversation: { ...conv, unread: 3 } });
  await Promise.resolve();
  assert.deepEqual(out.slice(n), [
    { t: "conversations", items: [conv] },
    { t: "messages", convId: "aci:1", items: [msg()], append: true },
    { t: "incoming", convId: "aci:1", msgId: "a.1" },
    { t: "conversations", items: [{ ...conv, unread: 3 }] },
  ]);
});

test("pending_conversation_updates_of_a_locked_session_are_dropped", async () => {
  const { core, out, h } = await boot();
  core.emit({ type: "conversationUpdated", conversation: conv });
  const locking = h({ t: "lock" });
  await locking;
  for (let i = 0; i < 3; i++) await tick();
  const i = out.findIndex((e) => e.t === "state" && e.state === "pair" && out.indexOf(e) > 0);
  assert.ok(!out.slice(i).some((e) => e.t === "conversations"), "nothing of the old session after the lock");
});

// ---- media picker ----

const READY = { status: "ready", days: [{ daysBack: 1, count: 2, bytes: 300 }, { daysBack: 2, count: 1, bytes: 50 }],
  remainingCapBytes: 1000, maxDays: 2, damaged: 1 };
const STATUS = { done: 1, total: 2, bytesDone: 100, bytesTotal: 300, failed: 0 };

test("media_backlog_is_answered_with_the_table_only", async () => {
  const { core, out, h } = await boot();
  await h({ t: "mediaBacklog" });
  assert.deepEqual(out.at(-1), { t: "mediaBacklog", status: "waiting" });
  core.client.backlog = JSON.stringify(READY);
  await h({ t: "mediaBacklog" });
  // The damaged count never leaves the worker.
  assert.deepEqual(out.at(-1), { t: "mediaBacklog", status: "ready", days: READY.days, remainingCapBytes: 1000, maxDays: 2 });
  for (const bad of [JSON.stringify({ ...READY, extra: 1 }), "not json", JSON.stringify({ status: "ready" })]) {
    core.client.backlog = bad;
    await h({ t: "mediaBacklog" });
    assert.deepEqual(out.at(-1), { t: "mediaBacklog", status: "failed" }, bad);
  }
  core.client.mediaBacklog = async () => { throw new Error("locked: <core text>"); };
  await h({ t: "mediaBacklog" });
  assert.deepEqual(out.at(-1), { t: "mediaBacklog", status: "failed" });
  assert.ok(!JSON.stringify(out).includes("core text"));
});

test("media_core_events_are_forwarded_with_fixed_fields", async () => {
  const { core, out } = await boot();
  core.emit({ type: "mediaBackfillProgress", conversationsDone: 1, conversationsTotal: 4, messagesDone: 99 });
  assert.deepEqual(out.at(-1), { t: "mediaBackfill", done: 1, total: 4 });
  core.emit({ type: "mediaLoadProgress", ...STATUS });
  assert.deepEqual(out.at(-1), { t: "mediaLoadProgress", ...STATUS });
  core.emit({ type: "mediaLoadProgress", ...STATUS }); // repeated: forwarded as is
  assert.deepEqual(out.at(-1), { t: "mediaLoadProgress", ...STATUS });
  core.emit({ type: "mediaLoadDone", kept: 2, failed: 0, extra: "ignored" });
  assert.deepEqual(out.at(-1), { t: "mediaLoadDone", kept: 2, failed: 0 });
  const n = out.length;
  for (const bad of [
    { type: "mediaBackfillProgress", conversationsDone: -1, conversationsTotal: 4, messagesDone: 0 },
    { type: "mediaLoadProgress", ...STATUS, done: 3 },
    { type: "mediaLoadProgress", ...STATUS, bytesDone: "1" },
    { type: "mediaLoadDone", kept: 1 },
  ]) core.emit(bad);
  assert.equal(out.length, n, "malformed core events never cross");
});

test("load_media_reports_its_outcome", async () => {
  const { core, out, h } = await boot();
  const states = () => out.filter((e) => e.t === "mediaLoadState").map((e) => e.state);
  await h({ t: "loadMedia", days: 2, maxBytes: 350 });
  assert.deepEqual(core.calls.filter((c) => c[0] === "loadMedia"), [["loadMedia", 2, 350]]);
  for (const [answer, state] of [
    [{ status: "nothingToLoad" }, "nothingToLoad"], [{ status: "waitingForServerTime" }, "waiting"],
    [{ status: "started", total: 1 }, "failed"], [{ status: "boom" }, "failed"],
  ]) {
    core.client.loadAnswer = JSON.stringify(answer);
    await h({ t: "loadMedia", days: 1, maxBytes: 1 });
    assert.equal(states().at(-1), state, JSON.stringify(answer));
  }
  core.client.loadMedia = async () => { throw new Error("days out of range"); };
  await h({ t: "loadMedia", days: 1, maxBytes: 1 });
  assert.equal(states().at(-1), "failed");
  assert.deepEqual(states().slice(0, 1), ["started"]);
  // Invalid commands never reach the core.
  const n = core.calls.length;
  await h({ t: "loadMedia", days: 0, maxBytes: 1 });
  await h({ t: "loadMedia", days: 46, maxBytes: 1 });
  await h({ t: "loadMedia", days: 3, maxBytes: -1 });
  assert.equal(core.calls.length, n);
});

test("already_running_shows_the_running_job_or_an_unreadable_one", async () => {
  const { core, out, h } = await boot();
  core.client.loadAnswer = JSON.stringify({ status: "alreadyRunning" });
  core.client.loadStatus = JSON.stringify(STATUS);
  await h({ t: "loadMedia", days: 2, maxBytes: 350 });
  assert.deepEqual(out.slice(-2), [{ t: "mediaLoadProgress", ...STATUS }, { t: "mediaLoadState", state: "alreadyRunning" }]);
  core.client.loadStatus = new Error("damaged job");
  await h({ t: "loadMedia", days: 2, maxBytes: 350 });
  assert.deepEqual(out.slice(-2), [{ t: "mediaLoadState", state: "unreadable" }, { t: "mediaLoadState", state: "alreadyRunning" }]);
  core.client.loadStatus = JSON.stringify({ ...STATUS, extra: 1 });
  await h({ t: "loadMedia", days: 2, maxBytes: 350 });
  assert.deepEqual(out.slice(-2), [{ t: "mediaLoadState", state: "unreadable" }, { t: "mediaLoadState", state: "alreadyRunning" }]);
  // The job ended in between: only the answer.
  core.client.loadStatus = "null";
  const n = out.length;
  await h({ t: "loadMedia", days: 2, maxBytes: 350 });
  assert.deepEqual(out.slice(n), [{ t: "mediaLoadState", state: "alreadyRunning" }]);
});

test("stop_media_load_reports_its_outcome", async () => {
  const { core, out, h } = await boot();
  await h({ t: "stopMediaLoad" });
  assert.deepEqual(out.at(-1), { t: "mediaLoadState", state: "stopped" });
  core.client.stopMediaLoad = async () => { throw new Error("locked"); };
  await h({ t: "stopMediaLoad" });
  assert.deepEqual(out.at(-1), { t: "mediaLoadState", state: "stopFailed" });
});

test("a_media_load_still_running_is_shown_after_unlock", async () => {
  let { out, core } = await boot({ loadStatus: JSON.stringify(STATUS) });
  assert.ok(core.calls.some((c) => c[0] === "mediaLoadStatus"));
  assert.deepEqual(out.at(-1), { t: "mediaLoadProgress", ...STATUS });
  ({ out } = await boot({ loadStatus: new Error("damaged job") }));
  assert.deepEqual(out.at(-1), { t: "mediaLoadState", state: "unreadable" });
  ({ out } = await boot());
  assert.ok(!out.some((e) => e.t.startsWith("mediaLoad")), "no job: nothing to show");
});

test("media_requests_without_a_session_are_answered", async () => {
  const { core, out, h } = await boot();
  await h({ t: "lock" });
  const n = core.calls.length;
  await h({ t: "mediaBacklog" });
  await h({ t: "loadMedia", days: 1, maxBytes: 1 });
  await h({ t: "stopMediaLoad" });
  assert.deepEqual(out.slice(-3), [
    { t: "mediaBacklog", status: "failed" }, { t: "mediaLoadState", state: "failed" }, { t: "mediaLoadState", state: "stopFailed" },
  ]);
  assert.equal(core.calls.length, n, "nothing reaches a locked core");
});

test("media_answers_after_lock_are_dropped", async () => {
  const { core, out, h } = await boot();
  let finish;
  core.client.mediaBacklog = () => new Promise((r) => { finish = r; });
  const pending = h({ t: "mediaBacklog" });
  await tick();
  await h({ t: "lock" });
  finish(JSON.stringify(READY));
  await pending;
  assert.ok(!out.some((e) => e.t === "mediaBacklog"));
});

test("refresh_group_is_forwarded_and_failures_stay_quiet", async () => {
  const { core, out, h } = await boot();
  const n = out.length;
  await h({ t: "refreshGroup", convId: "g:abc" });
  assert.deepEqual(core.calls.at(-1), ["refreshGroup", "g:abc"]);
  assert.equal(out.length, n, "a fetched state arrives as a conversation update");
  // Best effort: a failure (no server time yet, offline) is not shown.
  core.client.refreshGroup = async () => { throw new Error("group state: no server time"); };
  await h({ t: "refreshGroup", convId: "g:abc" });
  assert.equal(out.length, n);
});

// ---- group sending (step 3) ----

const gconv = (sendState) => ({ id: "g:abc", kind: "group", title: "Team", lastTs: 5, unread: 0, autoKeep: false, expireTimerS: null, sendState });
const lastConv = (out) => out.filter((e) => e.t === "conversations").at(-1)?.items.find((c) => c.id === "g:abc");

test("send_refusals_cross_as_fixed_codes", async () => {
  const { core, out, h } = await boot();
  for (const code of ["not-member", "admins-only", "pending", "ended"]) {
    core.client.sendText = async () => { throw new Error(code); };
    await h({ t: "sendText", convId: "g:abc", text: "hi" });
    assert.deepEqual(out.at(-1), { t: "error", where: "send", code, message: "" });
  }
  // A known fixed text keeps it (with code "failed").
  core.client.sendText = async () => { throw new Error("group state unavailable"); };
  await h({ t: "sendText", convId: "g:abc", text: "hi" });
  assert.deepEqual(out.at(-1), { t: "error", where: "send", code: "failed", message: "group state unavailable" });
});

test("group_send_result_carries_names_never_ids", async () => {
  const { core, out, h } = await boot();
  const m = { id: "me.7", convId: "g:abc", sender: "me", ts: 7, body: "hi", outgoing: true, status: "sent", attachments: [],
    notDelivered: 1, notDeliveredNames: ["Unknown member"] };
  core.client.sendText = async () => JSON.stringify({ message: m, syncOk: true, persistError: null, notDelivered: 1 });
  await h({ t: "sendText", convId: "g:abc", text: "hi" });
  assert.deepEqual(out.at(-1), { t: "messages", convId: "g:abc", items: [m], append: true });
  // A view with an id where a name belongs never crosses.
  core.client.sendText = async () => JSON.stringify({ message: { ...m, id: "me.8", notDeliveredIds: ["x"] }, syncOk: true, persistError: null, notDelivered: 1 });
  const n = out.length;
  await h({ t: "sendText", convId: "g:abc", text: "hi" });
  assert.equal(out.length, n);
});

test("retry_group_send_posts_the_update_and_retry_done", async () => {
  const { core, out, h } = await boot();
  const m = { id: "me.5", convId: "g:abc", sender: "me", ts: 5, body: "hi", outgoing: true, status: "sent", attachments: [] };
  core.client.retryGroupSend = async (c, id) => { core.calls.push(["retryGroupSend", c, id]); return JSON.stringify({ message: m, syncOk: true, persistError: null, notDelivered: 0 }); };
  await h({ t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
  assert.deepEqual(core.calls.at(-1), ["retryGroupSend", "g:abc", "me.5"]);
  assert.deepEqual(out.slice(-2), [
    { t: "messages", convId: "g:abc", items: [m], append: false },
    { t: "retryDone", convId: "g:abc", messageId: "me.5" },
  ]);
  // A failure: the error (fixed code or text), then retryDone all the same.
  core.client.retryGroupSend = async () => { throw new Error("ended"); };
  await h({ t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
  assert.deepEqual(out.slice(-2), [
    { t: "error", where: "send", code: "ended", message: "" },
    { t: "retryDone", convId: "g:abc", messageId: "me.5" },
  ]);
  core.client.retryGroupSend = async () => { throw new Error("nothing to retry"); };
  await h({ t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
  assert.deepEqual(out.slice(-2), [
    { t: "error", where: "send", code: "failed", message: "nothing to retry" },
    { t: "retryDone", convId: "g:abc", messageId: "me.5" },
  ]);
});

test("a_failed_refresh_shows_a_group_without_state_as_unavailable", async () => {
  const { core, out, h } = await boot();
  core.emit({ type: "conversationUpdated", conversation: gconv("loading") });
  await tick();
  assert.equal(lastConv(out).sendState, "loading");
  assert.ok(!Object.hasOwn(lastConv(out), "expireTimerS"), "the core's timer stays in the worker");
  let fail = true;
  core.client.refreshGroup = async (c) => { core.calls.push(["refreshGroup", c]); if (fail) throw new Error("group state: no server time"); return "fetched"; };
  await h({ t: "refreshGroup", convId: "g:abc" });
  await tick();
  assert.equal(lastConv(out).sendState, "unavailable");
  // A later update without a state stays unavailable.
  core.emit({ type: "conversationUpdated", conversation: { ...gconv("loading"), unread: 1 } });
  await tick();
  assert.equal(lastConv(out).sendState, "unavailable");
  // The Retry: loading while it runs.
  fail = false;
  const n = out.length;
  await h({ t: "refreshGroup", convId: "g:abc" });
  await tick();
  assert.equal(out.slice(n).filter((e) => e.t === "conversations").at(-1).items[0].sendState, "loading");
  // The fetched state arrives.
  core.emit({ type: "conversationUpdated", conversation: gconv("admins-only") });
  await tick();
  assert.equal(lastConv(out).sendState, "admins-only");
  // A group with a state never becomes unavailable (it keeps its stored state).
  fail = true;
  const m = out.length;
  await h({ t: "refreshGroup", convId: "g:abc" });
  await tick();
  assert.equal(out.length, m);
});

// ---- Attachment sends ----

/** A fake core send that resolves when told to; `progress(sent, total)` drives its callback. */
function sendFake(core) {
  const sends = [];
  core.client.sendAttachment = (convId, bytes, fileName, width, height, caption, retryOf, onProgress, onStarted) => {
    // The core copies the bytes, then zero-fills the caller's view.
    const copy = Uint8Array.from(bytes);
    core.calls.push(["sendAttachment", convId, copy, fileName, width, height, caption, retryOf]);
    let settle;
    const p = new Promise((res, rej) => { settle = { res, rej }; });
    sends.push({ onProgress, onStarted, settle, bytes });
    return p;
  };
  core.client.cancelAttachmentSend = (convId) => { core.calls.push(["cancelAttachmentSend", convId]); };
  return sends;
}

const sendCmd = (over = {}) => ({
  t: "sendAttachment", convId: "aci:1", bytes: Uint8Array.from([9, 8, 7]).buffer, fileName: "a.pdf", width: 640,
  height: 480, caption: "look", retryOf: null, ...over,
});

test("send_attachment_passes_arguments_in_order_and_forwards_progress", async () => {
  const { core, out, h } = await boot();
  const sends = sendFake(core);
  const cmd = sendCmd({ retryOf: "me.7" });
  const done = h(cmd);
  await tick();
  const call = core.calls.find((c) => c[0] === "sendAttachment");
  assert.deepEqual(call, ["sendAttachment", "aci:1", Uint8Array.from([9, 8, 7]), "a.pdf", 640, 480, "look", "me.7"]);
  assert.ok(sends[0].bytes instanceof Uint8Array);
  assert.equal(sends[0].bytes.buffer, cmd.bytes, "a view on the transferred buffer, not a copy");
  // The worker's buffer holds no plaintext once the core has its copy.
  assert.deepEqual([...new Uint8Array(cmd.bytes)], [0, 0, 0]);
  sends[0].onProgress(100, 1000);
  assert.deepEqual(out.at(-1), { t: "attachmentProgress", convId: "aci:1", sent: 100, total: 1000 });
  const result = { message: msg({ id: "me.9", outgoing: true, status: "sent", body: "look" }), syncOk: true,
    persistError: null, notDelivered: null };
  sends[0].settle.res(JSON.stringify(result));
  await done;
  assert.deepEqual(out.slice(-2), [
    { t: "messages", convId: "aci:1", items: [result.message], append: true },
    { t: "attachmentSendDone", convId: "aci:1", notSaved: false },
  ]);
});

test("send_attachment_progress_is_throttled_per_conversation", async () => {
  const { core, out, h } = await boot();
  const sends = sendFake(core);
  void h(sendCmd());
  void h(sendCmd({ convId: "aci:2" }));
  await tick();
  const progress = () => out.filter((e) => e.t === "attachmentProgress");
  for (let i = 1; i <= 50; i++) sends[0].onProgress(i, 1000);
  sends[1].onProgress(5, 1000); // another conversation has its own budget
  assert.deepEqual(progress().map((e) => [e.convId, e.sent]), [["aci:1", 1], ["aci:2", 5]]);
  // The last step always crosses.
  sends[0].onProgress(1000, 1000);
  assert.deepEqual(progress().at(-1), { t: "attachmentProgress", convId: "aci:1", sent: 1000, total: 1000 });
  await new Promise((r) => setTimeout(r, 120));
  sends[1].onProgress(6, 1000);
  assert.deepEqual(progress().at(-1), { t: "attachmentProgress", convId: "aci:2", sent: 6, total: 1000 });
  // A malformed value from the core never crosses.
  const n = progress().length;
  await new Promise((r) => setTimeout(r, 120));
  sends[1].onProgress(2000, 1000);
  sends[1].onProgress(-1, 1000);
  assert.equal(progress().length, n);
});

test("send_attachment_failures_cross_as_fixed_codes_with_the_conversation", async () => {
  const { core, out, h } = await boot();
  const sends = sendFake(core);
  const failed = (convId, error, notSaved = false) => ({ t: "attachmentSendFailed", convId, error, notSaved });
  let i = 0;
  for (const [convId, rejection, want] of [
    ["g:01", "admins-only", failed("g:01", "admins-only")],
    ["aci:1", "too-large", failed("aci:1", "too-large")],
    ["aci:1", "network", failed("aci:1", "network")],
    ["aci:1", "locked", failed("aci:1", "locked")],
    ["aci:1", "identity changed", failed("aci:1", "identity changed")],
    ["aci:1", "cancelled; the failed message could not be saved", failed("aci:1", "cancelled", true)],
    // Unknown text (never expected from the core) does not cross.
    ["aci:1", "https://cdn2.signal.org/x pic.png", failed("aci:1", "send failed")],
  ]) {
    const done = h(sendCmd({ convId }));
    await tick();
    sends[i++].settle.rej(new Error(rejection));
    await done;
    assert.deepEqual(out.at(-1), want, rejection);
    // In place of the generic error event.
    assert.notEqual(out.at(-2)?.t, "error");
  }
  // An unreadable result still means the core sent it.
  const done = h(sendCmd());
  await tick();
  sends[i].settle.res("not json");
  await done;
  assert.deepEqual(out.at(-1), { t: "attachmentSendDone", convId: "aci:1", notSaved: false });
});

test("send_attachment_done_or_failed_clears_the_progress_throttle", async () => {
  const { core, out, h } = await boot();
  const sends = sendFake(core);
  const progress = () => out.filter((e) => e.t === "attachmentProgress");
  let done = h(sendCmd());
  await tick();
  sends[0].onProgress(1, 1000);
  sends[0].settle.rej(new Error("network"));
  await done;
  // A new send right away: its first step crosses at once.
  done = h(sendCmd());
  await tick();
  sends[1].onProgress(2, 1000);
  assert.deepEqual(progress().map((e) => e.sent), [1, 2]);
  // A refused second send does not reset the running one's throttle.
  const refused = h(sendCmd());
  await tick();
  sends[2].settle.rej(new Error("upload in progress"));
  await refused;
  assert.deepEqual(out.at(-1), { t: "attachmentSendFailed", convId: "aci:1", error: "upload in progress", notSaved: false });
  sends[1].onProgress(3, 1000);
  assert.deepEqual(progress().map((e) => e.sent), [1, 2]);
  sends[1].settle.res(JSON.stringify({ message: msg({ id: "me.3", outgoing: true, status: "sent" }), syncOk: true,
    persistError: null, notDelivered: null }));
  await done;
  done = h(sendCmd());
  await tick();
  sends[3].onProgress(4, 1000);
  assert.deepEqual(progress().map((e) => e.sent), [1, 2, 4]);
});

test("rejected_send_attachment_commands_are_wiped", async () => {
  const { core, h } = await boot();
  sendFake(core);
  const n = core.calls.length;
  for (const bad of [sendCmd({ extra: 1 }), sendCmd({ width: 1.5 }), sendCmd({ fileName: "" })]) {
    await h(bad);
    assert.deepEqual([...new Uint8Array(bad.bytes)], [0, 0, 0], JSON.stringify(Object.keys(bad)));
  }
  // An oversized buffer is wiped too.
  const big = new ArrayBuffer(MAX_SEND + 1);
  new Uint8Array(big)[MAX_SEND] = 7;
  await h(sendCmd({ bytes: big }));
  assert.equal(new Uint8Array(big)[MAX_SEND], 0);
  // A typed array: its real ArrayBuffer is wiped too (M14).
  const view = Uint8Array.from([1, 2]);
  await h(sendCmd({ bytes: view, extra: 1 }));
  assert.deepEqual([...view], [0, 0]);
  // Another command: left alone; a getter is never called.
  const other = Uint8Array.from([5]).buffer;
  await h({ t: "openAttachment", bytes: other });
  assert.deepEqual([...new Uint8Array(other)], [5]);
  const sneaky = sendCmd({ extra: 1 });
  delete sneaky.bytes;
  let read = false;
  Object.defineProperty(sneaky, "bytes", { get: () => { read = true; return new ArrayBuffer(1); }, enumerable: true });
  await h(sneaky);
  assert.equal(read, false);
  assert.equal(core.calls.length, n);
});

test("cancel_attachment_send_reaches_the_core", async () => {
  const { core, h } = await boot();
  sendFake(core);
  await h({ t: "cancelAttachmentSend", convId: "aci:1" });
  assert.deepEqual(core.calls.at(-1), ["cancelAttachmentSend", "aci:1"]);
  // The download cancel still goes to its own core call.
  await h({ t: "cancelAttachment", msgId: "a.1", index: 0 });
  assert.deepEqual(core.calls.at(-1), ["cancelAttachment", "a.1", 0]);
});

test("invalid_send_attachment_commands_never_reach_the_core", async () => {
  const { core, h } = await boot();
  sendFake(core);
  const n = core.calls.length;
  for (const bad of [
    sendCmd({ bytes: new ArrayBuffer(MAX_SEND + 1) }),
    sendCmd({ bytes: new Uint8Array(3) }),
    sendCmd({ width: 1.5 }),
    sendCmd({ extra: 1 }),
    { t: "cancelAttachmentSend", convId: "aci:1", extra: 1 },
  ]) await h(bad);
  assert.equal(core.calls.length, n);
});

test("persist_error_text_never_crosses", async () => {
  const { core, out, h } = await boot();
  const sends = sendFake(core);
  const hostile = "storage error: https://cdn2.signal.org/attachments/abc?k=1 secret-plan.pdf";
  const result = (id) => JSON.stringify({ message: msg({ id, outgoing: true, status: "sent" }), syncOk: true,
    persistError: hostile, notDelivered: null });
  // Attachment send: a flag on the done event, no text.
  const done = h(sendCmd());
  await tick();
  sends[0].settle.res(result("me.1"));
  await done;
  assert.deepEqual(out.at(-1), { t: "attachmentSendDone", convId: "aci:1", notSaved: true });
  // Text and group retry: the fixed text only.
  core.client.sendText = async () => result("me.2");
  await h({ t: "sendText", convId: "aci:1", text: "hi" });
  assert.deepEqual(out.at(-1), { t: "error", where: "send", code: "failed", message: "sent, but could not be saved locally" });
  core.client.retryGroupSend = async () => result("me.3");
  await h({ t: "retryGroupSend", convId: "aci:1", messageId: "me.3" });
  assert.ok(out.some((e) => e.t === "error" && e.message === "sent, but could not be saved locally"));
  const all = JSON.stringify(out);
  for (const bit of ["cdn2", "https:", "secret-plan", "storage error", "k=1"]) assert.ok(!all.includes(bit), bit);
});

test("lock_clears_the_progress_throttle", async () => {
  const { core, out, h } = await boot();
  const sends = sendFake(core);
  void h(sendCmd());
  await tick();
  sends[0].onProgress(1, 1000);
  // Locked mid-upload: the old send's result is dropped (no done/failed), and its throttle with it.
  await h({ t: "lock" });
  await h({ t: "pair" });
  for (let i = 0; i < 6; i++) await tick();
  void h(sendCmd());
  await tick();
  sends.at(-1).onProgress(2, 1000);
  assert.deepEqual(out.filter((e) => e.t === "attachmentProgress").map((e) => e.sent), [1, 2]);
});

test("send_rejection_text_never_crosses", async () => {
  const { core, out, h } = await boot();
  const failed = (message) => ({ t: "error", where: "send", code: "failed", message });
  const cases = [
    // The core's own fixed texts, as it words them, cross as the text.
    ["protocol error: nothing to retry", failed("nothing to retry")],
    ["protocol error: message body too long", failed("message body too long")],
    ["protocol error: group state unavailable", failed("group state unavailable")],
    ["protocol error: identity changed", failed("identity changed")],
    // A retry of that message (or its removal) runs: not a send failure.
    ["protocol error: retry in progress", failed("retry in progress")],
    ["protocol error: nothing to retry; also failed to record status: storage error: vault k=1",
      failed("nothing to retry; the failed message could not be saved")],
    // Network and session failures: one fixed text each.
    ["network error: tls: host cdn2.signal.org secret-plan.pdf", failed("network error")],
    ["storage error: locked", failed("locked")],
    ["protocol error: not linked", failed("locked")],
    ["authentication rejected (HTTP 403)", failed("locked")],
    // Anything else: one fixed text, never the error's own.
    ["protocol error: https://cdn2.signal.org/attachments/abc?k=1", failed("send failed")],
    ["storage error: secret-plan.pdf", failed("send failed")],
    ["protocol error: nothing to retry!", failed("send failed")],
    ["RuntimeError: unreachable executed", failed("send failed")],
  ];
  for (const [rejection, want] of cases) {
    core.client.sendText = async () => { throw new Error(rejection); };
    await h({ t: "sendText", convId: "aci:1", text: "hi" });
    assert.deepEqual(out.at(-1), want, rejection);
    core.client.retryGroupSend = async () => { throw new Error(rejection); };
    await h({ t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
    assert.deepEqual(out.at(-2), want, rejection);
  }
  // Not even a thrown non-Error.
  core.client.sendText = async () => { throw "secret-plan.pdf"; };
  await h({ t: "sendText", convId: "aci:1", text: "hi" });
  assert.deepEqual(out.at(-1), failed("send failed"));
  const all = JSON.stringify(out);
  for (const bit of ["cdn2", "https:", "secret-plan", "k=1", "tls", "HTTP 403", "RuntimeError"]) {
    assert.ok(!all.includes(bit), bit);
  }
});

test("send_attachment_lets_the_file_buffer_go_once_the_core_has_its_copy", async () => {
  const v8 = await import("node:v8");
  const vm = await import("node:vm");
  v8.setFlagsFromString("--expose-gc");
  const gc = vm.runInNewContext("gc");
  const { core, out, h } = await boot();
  // A core that copies the bytes and keeps no reference to the caller's buffer.
  let settle;
  core.client.sendAttachment = (convId, bytes) => {
    core.calls.push(["sendAttachment", convId, Uint8Array.from(bytes)]);
    return new Promise((res) => { settle = res; });
  };
  let ref;
  const start = () => {
    const bytes = new ArrayBuffer(1024 * 1024);
    ref = new WeakRef(bytes);
    return h(sendCmd({ bytes }));
  };
  const done = start();
  for (let i = 0; i < 3; i++) await tick();
  assert.ok(core.calls.some((c) => c[0] === "sendAttachment"));
  // The send is still running: the worker must not hold the (wiped) buffer meanwhile.
  // (deref() keeps its target alive until the job ends: never called before a gc() in
  // the same job.)
  for (let i = 0; i < 3; i++) {
    await tick();
    gc();
  }
  await tick();
  assert.equal(ref.deref(), undefined, "the worker still holds the file's buffer during the send");
  settle(JSON.stringify({ message: msg({ id: "me.9", outgoing: true, status: "sent" }), syncOk: true,
    persistError: null, notDelivered: null }));
  await done;
  assert.deepEqual(out.at(-1), { t: "attachmentSendDone", convId: "aci:1", notSaved: false });
});

test("send_attachment_without_a_message_reports_done_only", async () => {
  // Delivered, but its disappearing timer removed it meanwhile: nothing to show.
  const { core, out, h } = await boot();
  const sends = sendFake(core);
  const done = h(sendCmd());
  await tick();
  const n = out.length;
  sends[0].settle.res(JSON.stringify({ message: null, syncOk: true, persistError: null, notDelivered: null }));
  await done;
  assert.deepEqual(out.slice(n), [{ t: "attachmentSendDone", convId: "aci:1", notSaved: false }]);
});

test("send_attachment_posts_started_before_progress", async () => {
  const { core, out, h } = await boot();
  const sends = sendFake(core);
  const done = h(sendCmd());
  await tick();
  assert.equal(typeof sends[0].onStarted, "function");
  const n = out.length;
  sends[0].onStarted("me.9");
  sends[0].onProgress(10, 100);
  assert.deepEqual(out.slice(n), [
    { t: "attachmentSendStarted", convId: "aci:1", messageId: "me.9" },
    { t: "attachmentProgress", convId: "aci:1", sent: 10, total: 100 },
  ]);
  // Once per send; a malformed id never crosses.
  sends[0].onStarted("me.10");
  assert.equal(out.length, n + 2);
  sends[0].settle.rej(new Error("network"));
  await done;
  const bad = h(sendCmd());
  await tick();
  const m = out.length;
  for (const id of ["", "x".repeat(LIMITS.id + 1), 9, null, undefined]) sends[1].onStarted(id);
  assert.equal(out.length, m, "malformed ids are dropped");
  sends[1].onStarted("me.11");
  assert.deepEqual(out.at(-1), { t: "attachmentSendStarted", convId: "aci:1", messageId: "me.11" });
  sends[1].settle.rej(new Error("network"));
  await bad;
  // After a lock, a late start of the old session is dropped.
  const late = h(sendCmd());
  await tick();
  await h({ t: "lock" });
  const k = out.length;
  sends[2].onStarted("me.12");
  assert.equal(out.length, k);
  sends[2].settle.rej(new Error("locked"));
  await late;
});

test("remove_failed_message_maps_errors_to_fixed_text", async () => {
  const { core, out, h } = await boot();
  let reject = null;
  core.client.removeFailedMessage = async (convId, messageId) => {
    core.calls.push(["removeFailedMessage", convId, messageId]);
    if (reject !== null) throw reject;
  };
  const n = out.length;
  await h({ t: "removeFailedMessage", convId: "aci:1", messageId: "me.5" });
  assert.deepEqual(core.calls.at(-1), ["removeFailedMessage", "aci:1", "me.5"]);
  assert.equal(out.length, n, "success: nothing posted (messageRemoved comes from the core)");
  // Removal refusals have their own signal (where "remove"), not a send error.
  const cant = { t: "error", where: "remove", code: "failed", message: "This message can't be removed." };
  const busy = { t: "error", where: "remove", code: "failed", message: "This message is busy. Try again in a moment." };
  for (const [rejection, want] of [
    [new Error("upload in progress"), busy],
    [new Error("not removable"), cant],
    [new Error("locked"), cant],
    [new Error("remove failed"), cant],
    [new Error("bad conversation id"), cant],
    [new Error("upload in progress; storage error: secret-plan.pdf"), cant],
    [new Error("storage error: vault https://cdn2.signal.org/x secret-plan.pdf"), cant],
    ["upload in progress", cant],
    [{ message: "upload in progress" }, cant],
  ]) {
    reject = rejection;
    await h({ t: "removeFailedMessage", convId: "aci:1", messageId: "me.5" });
    assert.deepEqual(out.at(-1), want, String(rejection?.message ?? rejection));
  }
  const all = JSON.stringify(out);
  for (const bit of ["cdn2", "secret-plan", "not removable", "remove failed", "storage"]) assert.ok(!all.includes(bit), bit);
  // A late answer after a lock is dropped; no session: answered as refused (M7).
  let release;
  core.client.removeFailedMessage = () => new Promise((_, rej) => { release = rej; });
  const pending = h({ t: "removeFailedMessage", convId: "aci:1", messageId: "me.5" });
  await tick();
  await h({ t: "lock" });
  const k = out.length;
  release(new Error("not removable"));
  await pending;
  assert.equal(out.length, k, "the late answer is dropped");
  await h({ t: "removeFailedMessage", convId: "aci:1", messageId: "me.5" });
  assert.deepEqual(out.slice(k), [cant], "no client: answered, so Remove can be pressed again");
});

test("pictures_posts_bytes_with_transfer", async () => {
  const { core, out, h, transfers } = await boot();
  const jpeg = Uint8Array.from([0xff, 0xd8, 0xff, 1]);
  const png = Uint8Array.from([0x89, 0x50, 0x4e, 0x47]);
  core.client.getPictures = async (ids) => {
    core.calls.push(["getPictures", ids]);
    return [
      { convId: "aci:1", bytes: jpeg },
      { convId: "g:2", bytes: null },
      { convId: "aci:3", bytes: png },
      { convId: "not-asked", bytes: Uint8Array.from([9, 9]) },
      { convId: "aci:1", bytes: Uint8Array.from([7]) }, // a second answer for one id
    ];
  };
  const n = out.length;
  await h({ t: "pictures", ids: ["aci:1", "g:2", "aci:3"], open: false });
  assert.deepEqual(core.calls.at(-1), ["getPictures", ["aci:1", "g:2", "aci:3"]]);
  const posted = out.slice(n);
  assert.deepEqual(posted.map((e) => ({ ...e, bytes: e.bytes && [...new Uint8Array(e.bytes)] })), [
    { t: "picture", convId: "aci:1", bytes: [0xff, 0xd8, 0xff, 1] },
    { t: "picture", convId: "g:2", bytes: null },
    { t: "picture", convId: "aci:3", bytes: [0x89, 0x50, 0x4e, 0x47] },
  ], "only for asked ids, once each; null crosses too (I2)");
  for (let i = n; i < out.length; i++) {
    if (out[i].bytes === null) {
      assert.equal(transfers[i], undefined, "no transfer list without bytes");
      continue;
    }
    assert.ok(out[i].bytes instanceof ArrayBuffer);
    assert.deepEqual(transfers[i], [out[i].bytes], "the buffer is in the transfer list");
  }
  assert.ok(out[n].bytes !== jpeg.buffer, "a fresh buffer of exactly its length");
  assert.equal(out[n].bytes.byteLength, 4);
  assert.ok(jpeg.every((x) => x === 0) && png.every((x) => x === 0), "the core's copies are zero-filled");

  // A view into a larger buffer (e.g. wasm memory) is copied and never written to.
  const backing = new Uint8Array([5, 5, 0xff, 0xd8, 5]);
  core.client.getPictures = async () => [{ convId: "aci:1", bytes: backing.subarray(2, 4) }];
  await h({ t: "pictures", ids: ["aci:1"], open: false });
  assert.deepEqual([...new Uint8Array(out.at(-1).bytes)], [0xff, 0xd8]);
  assert.deepEqual([...backing], [5, 5, 0xff, 0xd8, 5]);

  // Malformed answers post nothing; an oversize or empty picture of an asked id is wiped and
  // posts null (back to the initial).
  const big = new Uint8Array(524_289).fill(1);
  const m = out.length;
  for (const r of [null, "[]", {}, [null], [{ convId: 1, bytes: Uint8Array.from([1]) }]]) {
    core.client.getPictures = async () => r;
    await h({ t: "pictures", ids: ["aci:1"], open: false });
  }
  core.client.getPictures = async () => { throw new Error("locked"); };
  await h({ t: "pictures", ids: ["aci:1"], open: false });
  assert.equal(out.length, m, "nothing posted, not even an error");
  for (const bytes of [[1, 2], big, new Uint8Array(0)]) {
    core.client.getPictures = async () => [{ convId: "aci:1", bytes }];
    await h({ t: "pictures", ids: ["aci:1"], open: false });
    assert.deepEqual(out.at(-1), { t: "picture", convId: "aci:1", bytes: null });
  }
  assert.equal(out.length, m + 3);
  assert.ok(big.every((x) => x === 0), "an oversize picture is zero-filled");
});

test("picture_updated_refetches_one", async () => {
  const { core, out, transfers } = await boot();
  const answers = [[{ convId: "aci:1", bytes: Uint8Array.from([0xff, 0xd8, 0xff]) }], [{ convId: "aci:1", bytes: null }]];
  core.client.getPictures = async (ids) => { core.calls.push(["getPictures", ids]); return answers.shift(); };
  const n = out.length;
  core.emit({ type: "pictureUpdated", convId: "aci:1" });
  await tick();
  assert.deepEqual(core.calls.at(-1), ["getPictures", ["aci:1"]]);
  assert.deepEqual({ ...out.at(-1), bytes: [...new Uint8Array(out.at(-1).bytes)] },
    { t: "picture", convId: "aci:1", bytes: [0xff, 0xd8, 0xff] });
  assert.deepEqual(transfers.at(-1), [out.at(-1).bytes]);
  // Removed: null crosses, so the renderer drops its picture.
  core.emit({ type: "pictureUpdated", convId: "aci:1" });
  await tick();
  assert.deepEqual(out.at(-1), { t: "picture", convId: "aci:1", bytes: null });
  assert.equal(transfers.at(-1), undefined, "no transfer list without bytes");
  assert.equal(out.length, n + 2);
  // Malformed events never reach the core.
  const calls = core.calls.length;
  for (const e of [{ type: "pictureUpdated" }, { type: "pictureUpdated", convId: 1 }, { type: "pictureUpdated", convId: "" },
    { type: "pictureUpdated", convId: "x".repeat(LIMITS.id + 1) }, { type: "pictureUpdated", convId: "a", x: 1 },
    { t: "pictureUpdated", convId: "a" }]) {
    core.emit(e);
    await tick();
  }
  assert.equal(core.calls.length, calls);
  assert.equal(out.length, n + 2);
  // An answer for another id, or none, posts nothing.
  core.client.getPictures = async () => [{ convId: "other", bytes: Uint8Array.from([1]) }];
  core.emit({ type: "pictureUpdated", convId: "aci:1" });
  await tick();
  core.client.getPictures = async () => [];
  core.emit({ type: "pictureUpdated", convId: "aci:1" });
  await tick();
  assert.equal(out.length, n + 2);
});

test("late_picture_results_after_lock_dropped", async () => {
  const { core, out, h } = await boot();
  const pending = [];
  core.client.getPictures = () => new Promise((res) => pending.push(res));
  const p = h({ t: "pictures", ids: ["aci:1"], open: false });
  core.emit({ type: "pictureUpdated", convId: "aci:1" });
  await tick();
  assert.equal(pending.length, 2);
  await h({ t: "lock" });
  const n = out.length;
  const a = Uint8Array.from([0xff, 0xd8]);
  const b = Uint8Array.from([0xff, 0xd8]);
  pending[0]([{ convId: "aci:1", bytes: a }]);
  pending[1]([{ convId: "aci:1", bytes: b }]);
  await p;
  await tick();
  assert.equal(out.length, n, "pictures of a closed session are not posted");
  assert.ok(a.every((x) => x === 0) && b.every((x) => x === 0), "and are zero-filled");
  // No session: nothing is asked of the core.
  const calls = core.calls.length;
  await h({ t: "pictures", ids: ["aci:1"], open: false });
  assert.equal(core.calls.length, calls);
  assert.equal(out.length, n);
});

test("a_stale_picture_answer_never_overtakes_a_newer_one", async () => {
  const { core, out, h } = await boot();
  const pending = [];
  core.client.getPictures = (ids) => new Promise((res) => pending.push({ ids, res }));
  const p = h({ t: "pictures", ids: ["aci:1", "aci:2"], open: false }); // older request
  core.emit({ type: "pictureUpdated", convId: "aci:1" }); // newer, for aci:1 only
  await tick();
  assert.equal(pending.length, 2);
  const n = out.length;
  const fresh = Uint8Array.from([0xff, 0xd8, 2]);
  pending[1].res([{ convId: "aci:1", bytes: fresh }]);
  await tick();
  assert.deepEqual([...new Uint8Array(out.at(-1).bytes)], [0xff, 0xd8, 2]);
  const stale = Uint8Array.from([0xff, 0xd8, 1]);
  const other = Uint8Array.from([0x89, 0x50]);
  pending[0].res([{ convId: "aci:1", bytes: stale }, { convId: "aci:2", bytes: other }]);
  await p;
  const posted = out.slice(n).map((e) => [e.convId, [...new Uint8Array(e.bytes)]]);
  assert.deepEqual(posted, [["aci:1", [0xff, 0xd8, 2]], ["aci:2", [0x89, 0x50]]],
    "the older answer for aci:1 is dropped; aci:2 (not asked again) still crosses");
  assert.ok(stale.every((x) => x === 0), "the stale copy is zero-filled");

  // The older answer resolving first is dropped too (a newer call holds the id by then);
  // only the newer one posts.
  pending.length = 0;
  const q = h({ t: "pictures", ids: ["aci:1"], open: false });
  core.emit({ type: "pictureUpdated", convId: "aci:1" });
  await tick();
  const m = out.length;
  pending[0].res([{ convId: "aci:1", bytes: Uint8Array.from([0xff, 0xd8, 3]) }]);
  await q;
  pending[1].res([{ convId: "aci:1", bytes: null }]);
  await tick();
  assert.equal(out.length, m + 1, "the older answer lost the race: dropped");
  assert.deepEqual(out.at(-1), { t: "picture", convId: "aci:1", bytes: null });
});

test("picture_updated_posts_null_for_a_refused_entry", async () => {
  const { core, out } = await boot();
  const big = new Uint8Array(524_289).fill(1);
  for (const bytes of [big, new Uint8Array(0), [1, 2], "x"]) {
    core.client.getPictures = async () => [{ convId: "aci:1", bytes }];
    const n = out.length;
    core.emit({ type: "pictureUpdated", convId: "aci:1" });
    await tick();
    assert.deepEqual(out.slice(n), [{ t: "picture", convId: "aci:1", bytes: null }], String(bytes.length));
  }
  assert.ok(big.every((x) => x === 0), "the refused copy is zero-filled");
});

test("picture_requests_set_the_view_and_updates_only_serve", async () => {
  // C1: the pictureUpdated answer must not replace the core's view and fetch queue.
  const { core, h } = await boot();
  core.client.getPictures = async (...args) => { core.calls.push(["getPictures", ...args]); return []; };
  await h({ t: "pictures", ids: ["aci:1", "aci:2"], open: false });
  assert.deepEqual(core.calls.at(-1), ["getPictures", ["aci:1", "aci:2"], true, false]);
  // The open flag reaches the core with the view.
  await h({ t: "pictures", ids: ["g:1", "aci:2"], open: true });
  assert.deepEqual(core.calls.at(-1), ["getPictures", ["g:1", "aci:2"], true, true]);
  core.emit({ type: "pictureUpdated", convId: "aci:1" });
  await tick();
  assert.deepEqual(core.calls.at(-1), ["getPictures", ["aci:1"], false, false]);
});

test("picture_request_answer_posts_null_for_a_removed_picture", async () => {
  // I2 (a): a request answered with null (or a refused entry) for a shown id must remove the
  // shown image (a removal that raced the pictureUpdated answer); the renderer ignores a null
  // for an id it shows nothing for.
  const { core, out, h } = await boot();
  for (const bytes of [null, new Uint8Array(0)]) {
    core.client.getPictures = async () => [{ convId: "aci:1", bytes }];
    const n = out.length;
    await h({ t: "pictures", ids: ["aci:1"], open: false });
    assert.deepEqual(out.slice(n), [{ t: "picture", convId: "aci:1", bytes: null }]);
  }
});

test("an_empty_pictures_request_clears_the_core_view", async () => {
  // M3: getPictures([], true) clears the core's view set and fetch queue.
  const { core, out, h } = await boot();
  core.client.getPictures = async (...args) => { core.calls.push(["getPictures", ...args]); return []; };
  const n = out.length;
  await h({ t: "pictures", ids: [], open: false });
  assert.deepEqual(core.calls.at(-1), ["getPictures", [], true, false]);
  assert.equal(out.length, n, "nothing to post");
});

test("incoming_is_posted_only_for_a_new_incoming_message", async () => {
  const { core, out, h } = await boot();
  const incomings = () => out.filter((e) => e.t === "incoming");
  // An openConversation page (posted with append) and older pages: no.
  await h({ t: "openConversation", convId: "aci:1" });
  assert.equal(out.at(-1).append, true);
  await h({ t: "loadMore", convId: "aci:1", before: 5 });
  // Updates (a keep, an edit, a receipt): no.
  core.emit({ type: "messageUpdated", message: msg() });
  // An update posts as an update (the renderer shows it only if it has the message), an
  // addition does not.
  assert.deepEqual(out.at(-1), { t: "messages", convId: "aci:1", items: [msg()], append: true, update: true });
  core.emit({ type: "messageAdded", message: msg({ id: "o.9", outgoing: true, status: "sent" }) });
  assert.equal("update" in out.at(-1), false);
  // Our own (sent here, or a sync transcript from the phone): no.
  core.emit({ type: "messageAdded", message: msg({ id: "o.1", outgoing: true, status: "sent" }) });
  await h({ t: "sendText", convId: "aci:1", text: "yo" });
  // Malformed: no.
  core.emit({ type: "messageAdded", message: { evil: 1 } });
  assert.deepEqual(incomings(), []);
  // A new incoming message: once, after its messages post, with the conversation id only.
  core.emit({ type: "messageAdded", message: msg({ id: "a.2" }) });
  assert.deepEqual(out.slice(-2), [
    { t: "messages", convId: "aci:1", items: [msg({ id: "a.2" })], append: true },
    { t: "incoming", convId: "aci:1", msgId: "a.2" },
  ]);
  assert.equal(incomings().length, 1);
});

test("incoming_is_posted_in_core_order_before_the_conversation", async () => {
  // receive.rs emits MessageAdded before ConversationUpdated for a new conversation.
  const { core, out } = await boot();
  const n = out.length;
  core.emit({ type: "messageAdded", message: msg({ id: "n.1", convId: "aci:9" }) });
  core.emit({ type: "conversationUpdated", conversation: { ...conv, id: "aci:9" } });
  await Promise.resolve();
  const kinds = out.slice(n).map((e) => e.t);
  assert.deepEqual(kinds.slice(0, 2), ["messages", "incoming"]);
  assert.deepEqual(out.slice(n)[1], { t: "incoming", convId: "aci:9", msgId: "n.1" });
  assert.ok(kinds.includes("conversations"));
});

test("sender_names_changed_reloads_the_open_group_only", async () => {
  const { core, out, h } = await boot();
  const gm = (over = {}) => msg({ id: "a.9", convId: "g:abc", senderName: "Bea", ...over });
  core.client.messages = async (c, b, l) => { core.calls.push(["messages", c, b, l]); return JSON.stringify([gm()]); };
  await h({ t: "openConversation", convId: "g:abc" });
  const reads = () => core.calls.filter((c) => c[0] === "messages");
  assert.equal(reads().length, 1);
  const n = out.length;
  // Another conversation: nothing.
  core.emit({ type: "senderNamesChanged", convId: "g:other" });
  for (let i = 0; i < 3; i++) await tick();
  assert.equal(reads().length, 1);
  assert.equal(out.length, n, "the event itself never crosses");
  // The open group: its latest page again.
  core.emit({ type: "senderNamesChanged", convId: "g:abc" });
  for (let i = 0; i < 3; i++) await tick();
  assert.equal(reads().length, 2);
  assert.deepEqual(reads().at(-1), ["messages", "g:abc", Number.NaN, PAGE_SIZE]);
  assert.deepEqual(out.slice(n), [{ t: "messages", convId: "g:abc", items: [gm()], append: false }]);
  // Malformed events reload nothing.
  for (const bad of [
    { type: "senderNamesChanged", convId: "g:abc", extra: 1 }, { type: "senderNamesChanged", convId: 7 },
    { type: "senderNamesChanged", convId: "" }, { type: "senderNamesChanged", convId: "g".repeat(LIMITS.id + 1) },
    { type: "senderNamesChanged" }, { type: "senderNamesChanged", convIds: ["g:abc"] },
  ]) core.emit(bad);
  for (let i = 0; i < 3; i++) await tick();
  assert.equal(reads().length, 2);
  // After a lock nothing is open any more.
  await h({ t: "lock" });
  core.emit({ type: "senderNamesChanged", convId: "g:abc" });
  for (let i = 0; i < 3; i++) await tick();
  assert.equal(reads().length, 2);
});

test("sender_names_changed_bursts_coalesce_into_at_most_one_more_reload", async () => {
  const { core, out, h } = await boot();
  let n = 0; const waiting = [];
  core.client.messages = async (c, b, l) => {
    core.calls.push(["messages", c, b, l]);
    const k = ++n;
    if (k === 1) return JSON.stringify([msg({ id: "a.9", convId: "g:abc", senderName: "open" })]);
    await new Promise((r) => waiting.push(r));
    return JSON.stringify([msg({ id: "a.9", convId: "g:abc", senderName: "call" + k })]);
  };
  await h({ t: "openConversation", convId: "g:abc" });
  const reads = () => core.calls.filter((c) => c[0] === "messages");
  const base = reads().length;
  const m0 = out.length;
  for (let i = 0; i < 10; i++) core.emit({ type: "senderNamesChanged", convId: "g:abc" });
  for (let i = 0; i < 3; i++) await tick();
  assert.equal(reads().length - base, 1, "one reload in flight");
  waiting.shift()();
  for (let i = 0; i < 5; i++) await tick();
  assert.equal(reads().length - base, 2, "exactly one more for the dirty flag");
  waiting.shift()();
  for (let i = 0; i < 5; i++) await tick();
  assert.equal(reads().length - base, 2);
  const pages = out.slice(m0).filter((e) => e.t === "messages");
  assert.equal(pages.at(-1).items[0].senderName, "call" + n, "the last page is from the last call");
  // Idle again: a new event reloads once more.
  core.emit({ type: "senderNamesChanged", convId: "g:abc" });
  for (let i = 0; i < 3; i++) await tick();
  assert.equal(reads().length - base, 3);
  waiting.shift()();
  for (let i = 0; i < 3; i++) await tick();
  // A lock cancels the pending reload.
  core.emit({ type: "senderNamesChanged", convId: "g:abc" });
  for (let i = 0; i < 3; i++) await tick();
  core.emit({ type: "senderNamesChanged", convId: "g:abc" });
  const before = out.length;
  await h({ t: "lock" });
  while (waiting.length) waiting.shift()();
  for (let i = 0; i < 5; i++) await tick();
  assert.equal(reads().length - base, 4, "no reload after the lock");
  assert.ok(!out.slice(before).some((e) => e.t === "messages"));
});

test("a_deleted_incoming_message_posts_no_incoming_event", async () => {
  const { core, out } = await boot();
  const tomb = msg({ id: "a.9", body: "", deleted: true });
  core.emit({ type: "messageAdded", message: tomb });
  assert.deepEqual(out.at(-1), { t: "messages", convId: "aci:1", items: [tomb], append: true });
  assert.deepEqual(out.filter((e) => e.t === "incoming"), [], "no notification for a tombstone");
  // A live incoming message still notifies; an edited one (messageUpdated) never does.
  core.emit({ type: "messageUpdated", message: msg({ id: "a.1", edited: true }) });
  assert.deepEqual(out.filter((e) => e.t === "incoming"), []);
  core.emit({ type: "messageAdded", message: msg({ id: "a.10" }) });
  assert.equal(out.filter((e) => e.t === "incoming").length, 1);
});

test("reaction_notify_posts_incoming", async () => {
  // Facts 5.11: the core's reactionNotify (someone else added a reaction to our message,
  // after its commit) becomes the same content-free incoming post as a new message, and
  // nothing else; the shell's notifier applies the setting, visibility and rate window.
  const { core, out } = await boot();
  const incomings = () => out.filter((e) => e.t === "incoming");
  let n = out.length;
  core.emit({ type: "reactionNotify", convId: "g:abc", messageId: "me.1" });
  assert.deepEqual(out.slice(n), [{ t: "incoming", convId: "g:abc", msgId: "me.1" }]);
  // Strict: exactly type, convId and messageId, the ids 1..LIMITS.id code units. Anything else: nothing.
  n = out.length;
  core.emit({ type: "reactionNotify", convId: "g:abc" });
  core.emit({ type: "reactionNotify", convId: "g:abc", messageId: "me.1", emoji: "x" });
  core.emit({ type: "reactionNotify" });
  core.emit({ type: "reactionNotify", convId: 7 });
  core.emit({ type: "reactionNotify", convId: "" });
  core.emit({ type: "reactionNotify", convId: "a".repeat(LIMITS.id + 1) });
  core.emit({ type: "reactionNotify", convId: "g:abc", message: msg() });
  assert.deepEqual(out.slice(n), []);
  // A burst: one post each; the shell's window collapses them (notifier tests).
  core.emit({ type: "reactionNotify", convId: "aci:1", messageId: "me.2" });
  core.emit({ type: "reactionNotify", convId: "aci:1", messageId: "me.2" });
  assert.equal(incomings().length, 3);
});

// ---- send actions (replies, mentions, reactions, edits, deletes) ----------------------------

const HA = "0123456789abcdef0123456789abcdef";
const OBJ = "\uFFFC";

test("send_text_passes_the_reply_target_and_mentions_to_the_core", async () => {
  const { core, out, h } = await boot();
  const got = [];
  core.client.sendText = async (...args) => {
    got.push(args);
    return JSON.stringify({ message: msg({ id: "me.2", outgoing: true, status: "sent", body: args[1] }), syncOk: true, persistError: null });
  };
  await h({ t: "sendText", convId: "g:1", text: "plain" });
  await h({ t: "sendText", convId: "g:1", text: `hi ${OBJ}`, replyTo: "a.1", mentions: [{ start: 3, length: 1, member: HA }] });
  assert.deepEqual(got[0], ["g:1", "plain", null, null, null]);
  assert.deepEqual(got[1], ["g:1", `hi ${OBJ}`, "a.1", JSON.stringify([{ start: 3, length: 1, member: HA }]), null]);
  // The core's refusals of a reply or mention cross as their fixed texts.
  for (const [rejection, message] of [["protocol error: bad reply target", "bad reply target"], ["protocol error: bad mention", "bad mention"]]) {
    core.client.sendText = async () => { throw new Error(rejection); };
    await h({ t: "sendText", convId: "g:1", text: "x", replyTo: "a.1" });
    assert.deepEqual(out.at(-1), { t: "error", where: "send", code: "failed", message });
  }
});

test("send_attachment_passes_the_reply_target_and_mentions_last", async () => {
  const { core, out, h } = await boot();
  const got = [];
  core.client.sendAttachment = async (...args) => {
    got.push(args.slice(9, 12));
    throw new Error("bad mention");
  };
  await h(sendCmd({ caption: `${OBJ} look`, replyTo: "a.1", mentions: [{ start: 0, length: 1, member: HA }] }));
  assert.deepEqual(got[0], ["a.1", JSON.stringify([{ start: 0, length: 1, member: HA }]), null]);
  assert.deepEqual(out.at(-1), { t: "attachmentSendFailed", convId: "aci:1", error: "bad mention", notSaved: false });
  core.client.sendAttachment = async (...args) => { got.push(args.slice(9, 12)); throw new Error("bad reply target"); };
  await h(sendCmd());
  assert.deepEqual(got[1], [null, null, null]);
  assert.deepEqual(out.at(-1), { t: "attachmentSendFailed", convId: "aci:1", error: "bad reply target", notSaved: false });
});

test("an_edit_passes_its_keeps_to_the_core_as_json", async () => {
  const { core, h } = await boot();
  const got = [];
  core.client.sendEdit = async (...args) => { got.push(args); return JSON.stringify({ status: "sent" }); };
  await h({ t: "edit", convId: "g:1", msgId: "me.1", text: `the ${OBJ} plan`, keep: [{ start: 0, from: 0 }, { start: 4, from: 4 }] });
  assert.deepEqual(got, [["me.1", `the ${OBJ} plan`, null, JSON.stringify([{ start: 0, from: 0 }, { start: 4, from: 4 }]), null]]);
});

test("styles_reach_the_core_as_json", async () => {
  const { core, h } = await boot();
  const styles = [{ start: 0, length: 2, style: "bold" }];
  const json = '[{"start":0,"length":2,"style":"bold"}]';
  const texts = [];
  core.client.sendText = async (...args) => {
    texts.push(args);
    return JSON.stringify({ message: msg({ id: "me.2", outgoing: true, status: "sent", body: args[1] }), syncOk: true, persistError: null });
  };
  await h({ t: "sendText", convId: "g:1", text: "hi there", styles });
  await h({ t: "sendText", convId: "g:1", text: "hi there" });
  assert.deepEqual(texts, [["g:1", "hi there", null, null, json], ["g:1", "hi there", null, null, null]]);
  const edits = [];
  core.client.sendEdit = async (...args) => { edits.push(args); return JSON.stringify({ status: "sent" }); };
  await h({ t: "edit", convId: "g:1", msgId: "me.1", text: "hi there", styles });
  await h({ t: "edit", convId: "g:1", msgId: "me.1", text: "hi there" });
  await h({ t: "edit", convId: "g:1", msgId: "me.1", text: "hi there", styles: [] });
  // Absent: null (the core's old path, its lost-spoiler guard); an empty list: "[]" (explicitly none).
  assert.deepEqual(edits, [
    ["me.1", "hi there", null, null, json], ["me.1", "hi there", null, null, null], ["me.1", "hi there", null, null, "[]"],
  ]);
  const atts = [];
  core.client.sendAttachment = async (...args) => { atts.push(args.slice(9, 12)); throw new Error("bad range"); };
  await h(sendCmd({ caption: "hi there", styles }));
  await h(sendCmd({ caption: "hi there" }));
  assert.deepEqual(atts, [[null, null, json], [null, null, null]]);
});

// The core's refusal of a style range (one that splits a surrogate pair) crosses as its fixed text.
test("a_core_bad_range_on_send_text_crosses_as_its_text", async () => {
  const { core, out, h } = await boot();
  core.client.sendText = async () => { throw new Error("protocol error: bad range"); };
  await h({ t: "sendText", convId: "g:1", text: "\u{1F600}", styles: [{ start: 0, length: 1, style: "bold" }] });
  assert.deepEqual(out.at(-1), { t: "error", where: "send", code: "failed", message: "bad range" });
});

test("message_actions_map_to_the_core_and_answer_with_fixed_codes", async () => {
  const { core, out, h } = await boot();
  const got = [];
  let answer = JSON.stringify({ status: "sent" });
  for (const name of ["sendReaction", "sendEdit", "sendDelete", "retryAction"]) {
    core.client[name] = async (...args) => { got.push([name, ...args]); return answer; };
  }
  await h({ t: "react", convId: "g:1", msgId: "a.1", emoji: "\u{1F44D}", remove: false });
  await h({ t: "react", convId: "g:1", msgId: "a.1", emoji: "\u{1F525}", remove: true });
  await h({ t: "edit", convId: "g:1", msgId: "me.1", text: "new" });
  await h({ t: "edit", convId: "g:1", msgId: "me.1", text: `hi ${OBJ}`, mentions: [{ start: 3, length: 1, member: HA }] });
  await h({ t: "delete", convId: "g:1", msgId: "me.1" });
  answer = JSON.stringify({ status: "queued" });
  await h({ t: "retry", convId: "g:1", msgId: "me.1" });
  assert.deepEqual(got, [
    ["sendReaction", "a.1", "\u{1F44D}", false],
    ["sendReaction", "a.1", "\u{1F525}", true],
    ["sendEdit", "me.1", "new", null, null, null],
    ["sendEdit", "me.1", `hi ${OBJ}`, JSON.stringify([{ start: 3, length: 1, member: HA }]), null, null],
    ["sendDelete", "me.1"],
    ["retryAction", "me.1"],
  ]);
  const dones = out.filter((e) => e.t === "actionDone");
  assert.deepEqual(dones.map((e) => [e.action, e.msgId, e.status]), [
    ["react", "a.1", "sent"], ["react", "a.1", "sent"], ["edit", "me.1", "sent"], ["edit", "me.1", "sent"],
    ["delete", "me.1", "sent"], ["retry", "me.1", "queued"],
  ]);
  assert.deepEqual(dones[0], { t: "actionDone", action: "react", convId: "g:1", msgId: "a.1", status: "sent" });
  // Refusals cross as the core's fixed code; anything else is "send failed"; nothing of the text.
  const cases = [
    ["too old", "too old"], ["not own message", "not own message"], ["send queue full", "send queue full"],
    ["bad emoji", "bad emoji"], ["locked", "locked"], ["send failed", "send failed"],
    ["protocol error: too old", "send failed"], ["storage error: vault k=1 secret", "send failed"],
    ["RuntimeError: unreachable", "send failed"],
  ];
  for (const [rejection, error] of cases) {
    core.client.sendEdit = async () => { throw new Error(rejection); };
    await h({ t: "edit", convId: "g:1", msgId: "me.1", text: "x" });
    assert.deepEqual(out.at(-1), { t: "actionFailed", action: "edit", convId: "g:1", msgId: "me.1", error }, rejection);
  }
  core.client.sendDelete = async () => { throw "secret"; };
  await h({ t: "delete", convId: "g:1", msgId: "me.1" });
  assert.equal(out.at(-1).error, "send failed");
  // A malformed answer: the action went to the core (its local effect comes as an event),
  // so it reads as queued, never as sent.
  core.client.sendReaction = async () => JSON.stringify({ status: "sent", id: "a.1" });
  await h({ t: "react", convId: "g:1", msgId: "a.1", emoji: "\u{1F44D}", remove: false });
  assert.equal(out.at(-1).status, "queued");
  const all = JSON.stringify(out);
  for (const bit of ["k=1", "secret", "RuntimeError", "protocol error"]) assert.ok(!all.includes(bit), bit);
});

test("message_actions_without_a_session_are_answered_locked", async () => {
  const { core, out, h } = await boot();
  core.sessionState("closed", "locked");
  for (const cmd of [
    { t: "react", convId: "g:1", msgId: "a.1", emoji: "\u{1F44D}", remove: false },
    { t: "edit", convId: "g:1", msgId: "me.1", text: "x" },
    { t: "delete", convId: "g:1", msgId: "me.1" },
    { t: "retry", convId: "g:1", msgId: "me.1" },
  ]) {
    await h(cmd);
    assert.deepEqual(out.at(-1), { t: "actionFailed", action: cmd.t, convId: "g:1", msgId: cmd.msgId, error: "locked" });
  }
  await h({ t: "members", convId: "g:1" });
  assert.deepEqual(out.at(-1), { t: "members", convId: "g:1", failed: true });
});

test("action_answers_after_lock_are_dropped", async () => {
  const { core, out, h } = await boot();
  let settle;
  core.client.sendDelete = () => new Promise((res) => { settle = res; });
  const p = h({ t: "delete", convId: "g:1", msgId: "me.1" });
  await tick();
  await h({ t: "lock" });
  settle(JSON.stringify({ status: "sent" }));
  await p;
  assert.ok(!out.some((e) => e.t === "actionDone"));
});

test("members_are_parsed_strictly_and_a_failure_carries_no_items", async () => {
  const { core, out, h } = await boot();
  const list = [{ handle: HA, name: "Ana" }, { handle: "f".repeat(32), name: "Unknown member" }];
  core.client.groupMembers = async (c) => { core.calls.push(["groupMembers", c]); return JSON.stringify(list); };
  await h({ t: "members", convId: "g:1" });
  assert.deepEqual(core.calls.at(-1), ["groupMembers", "g:1"]);
  assert.deepEqual(out.at(-1), { t: "members", convId: "g:1", items: list });
  for (const bad of [
    async () => JSON.stringify([{ handle: "aci:11111111-2222-4333-8444-555555555555", name: "Ana" }]),
    async () => JSON.stringify([{ handle: HA, name: "Ana", aci: "x" }]),
    async () => JSON.stringify({ members: [] }),
    async () => "not json",
    async () => { throw new Error("protocol error: no member list"); },
  ]) {
    core.client.groupMembers = bad;
    await h({ t: "members", convId: "g:1" });
    // No items: the shell keeps the chat's handles from the last good answer.
    assert.deepEqual(out.at(-1), { t: "members", convId: "g:1", failed: true });
  }
  // An empty list is an answer (a group of us alone), not a failure.
  core.client.groupMembers = async () => "[]";
  await h({ t: "members", convId: "g:1" });
  assert.deepEqual(out.at(-1), { t: "members", convId: "g:1", items: [] });
  assert.ok(!JSON.stringify(out).includes("aci:1111"));
});

test("a_session_closed_inside_the_core_callback_is_freed_after_it_returns_once", async () => {
  const { core, out } = await boot();
  let inside = false;
  const frees = [];
  core.client.free = () => frees.push(inside);
  // The core calls on_state while it runs; freeing the handle there would re-enter it.
  inside = true;
  core.sessionState("closed", "terminated: replaced");
  core.sessionState("closed", "terminated: replaced");
  inside = false;
  assert.deepEqual(frees, [], "not freed inside the callback");
  assert.deepEqual(out.slice(-2), [{ t: "state", state: "pair" }, { t: "pairState", state: "closed", reason: "terminated" }]);
  for (let i = 0; i < 3; i++) await tick();
  assert.deepEqual(frees, [false], "freed once, after the callback returned");
});

test("chat_list_shows_loading_until_first_list", async () => {
  // The stored list's load ends with `complete: true`, even when it is empty, so the
  // renderer knows when to stop showing "Loading..."; live updates never carry it.
  const { core, out } = await boot();
  assert.deepEqual(out.filter((e) => e.t === "conversations"), [{ t: "conversations", items: [conv], complete: true }]);
  core.emit({ type: "conversationUpdated", conversation: { ...conv, title: "L" } });
  await tick();
  assert.deepEqual(out.filter((e) => e.t === "conversations").at(-1), { t: "conversations", items: [{ ...conv, title: "L" }] });

  const empty = fakeCore();
  empty.client.conversations = async () => "[]";
  const got = [];
  startWorker(empty, "wss://relay.example", "https://app.example", (e) => got.push(e));
  for (let i = 0; i < 4; i++) await tick();
  assert.deepEqual(got.filter((e) => e.t === "conversations"), [{ t: "conversations", items: [], complete: true }]);
});

test("messages_show_loading_until_first_page", async () => {
  // Opening a chat always answers with a page, an empty one too, so the renderer knows when
  // to stop showing "Loading..."; an older page that is empty posts nothing (as before).
  const { core, out, h } = await boot();
  await h({ t: "openConversation", convId: "aci:1" });
  assert.deepEqual(out.at(-1), { t: "messages", convId: "aci:1", items: [msg()], append: true, first: true });
  // A live message is not the answer: no marker.
  core.emit({ type: "messageAdded", message: msg({ id: "a.9" }) });
  assert.equal("first" in out.findLast((e) => e.t === "messages"), false);
  await h({ t: "loadMore", convId: "aci:1", before: 1 });
  assert.equal("first" in out.at(-1), false, "an older page is not the answer either");
  core.client.messages = async () => "[]";
  await h({ t: "openConversation", convId: "aci:1" });
  assert.deepEqual(out.at(-1), { t: "messages", convId: "aci:1", items: [], append: true, first: true });
  const n = out.length;
  await h({ t: "loadMore", convId: "aci:1", before: 1 });
  assert.equal(out.length, n);
});

test("a_failed_load_still_ends_the_loading", async () => {
  // The list: an empty complete list, then the error. A chat: an empty page, then the error
  // (in that order, so the chat keeps showing the error).
  const core = fakeCore();
  core.client.conversations = async () => { throw new Error("vault read failed"); };
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  for (let i = 0; i < 4; i++) await tick();
  const at = out.findIndex((e) => e.t === "conversations");
  assert.deepEqual(out[at], { t: "conversations", items: [], complete: true });
  assert.equal(out[at + 1].t, "error");
  core.client.messages = async () => { throw new Error("vault read failed"); };
  await h({ t: "openConversation", convId: "aci:1" });
  assert.deepEqual(out.slice(-2).map((e) => e.t), ["messages", "error"]);
  assert.deepEqual(out.at(-2), { t: "messages", convId: "aci:1", items: [], append: true, first: true });
  const n = out.length;
  await h({ t: "loadMore", convId: "aci:1", before: 1 });
  assert.deepEqual(out.slice(n).map((e) => e.t), ["error"], "an older page that failed posts no page");
});

test("a_malformed_answer_still_ends_the_loading", async () => {
  const core = fakeCore();
  core.client.conversations = async () => JSON.stringify({ not: "a list" });
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  for (let i = 0; i < 4; i++) await tick();
  assert.deepEqual(out.filter((e) => e.t === "conversations"), [{ t: "conversations", items: [], complete: true }]);
  core.client.messages = async () => JSON.stringify({ not: "a list" });
  await h({ t: "openConversation", convId: "aci:1" });
  assert.deepEqual(out.at(-1), { t: "messages", convId: "aci:1", items: [], append: true, first: true });
  const n = out.length;
  await h({ t: "loadMore", convId: "aci:1", before: 1 });
  assert.equal(out.length, n);
});

test("locked_is_reported_only_after_the_core_locked", async () => {
  const { core, out, h } = await boot();
  let release;
  core.client.lock = () => { core.calls.push(["lock"]); return new Promise((r) => { release = r; }); };
  const n = out.length;
  const p = h({ t: "lock" });
  await tick();
  assert.deepEqual(out.slice(n), [{ t: "locking" }], "no locked state while the keys may still be in memory");
  release();
  await p;
  assert.deepEqual(out.slice(n), [{ t: "locking" }, { t: "state", state: "pair" }, { t: "pairState", state: "closed", reason: "locked" }]);
});

test("a_lock_that_throws_reports_lockFailed_not_locked", async () => {
  const { core, out, h } = await boot();
  core.client.lock = async () => { throw new WebAssembly.RuntimeError("unreachable"); };
  const n = out.length;
  await h({ t: "lock" });
  assert.deepEqual(out.slice(n), [{ t: "locking" }, { t: "lockFailed" }]);
});

test("wasm_traps_in_core_calls_are_reported_ordinary_rejections_are_not", async () => {
  const core = fakeCore();
  const out = [];
  const traps = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e), (e) => traps.push(e));
  for (let i = 0; i < 4; i++) await tick();
  core.client.sendText = async () => { throw new Error("network"); };
  await h({ t: "sendText", convId: "aci:1", text: "a" });
  assert.equal(traps.length, 0, "an ordinary core rejection is not a trap");
  assert.ok(out.some((e) => e.t === "error" && e.where === "send"), "and is handled as before");
  const trap = new WebAssembly.RuntimeError("unreachable");
  core.client.sendText = async () => { throw trap; };
  await h({ t: "sendText", convId: "aci:1", text: "b" });
  core.client.markConversationRead = () => { throw trap; }; // a synchronous trap too
  // Uncaught by the command: rejects (worker.ts reports it again, deduplicated there too).
  await h({ t: "markRead", convId: "aci:1" }).catch(() => {});
  assert.deepEqual(traps, [trap], "reported once per trap");
  const t2 = new WebAssembly.RuntimeError("memory access out of bounds");
  core.client.markConversationRead = () => { throw t2; };
  await h({ t: "markRead", convId: "aci:1" }).catch(() => {});
  assert.deepEqual(traps, [trap, t2]);
});

// ---- Task 2 fix round 4 -------------------------------------------------------------
test("traps_in_the_module_level_core_calls_are_reported", async () => {
  // (b) core.pair and core.qrMatrix are watched too: a trap there reaches onTrap (worker.ts
  // makes it the shell's coreFailed), and is handled as before (closed "failed").
  const trap = new WebAssembly.RuntimeError("unreachable");
  const core = fakeCore();
  core.pair = async () => { throw trap; };
  const out = [];
  const traps = [];
  startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e), (e) => traps.push(e));
  for (let i = 0; i < 4; i++) await tick();
  assert.deepEqual(traps, [trap]);
  assert.deepEqual(out.at(-1), { t: "pairState", state: "closed", reason: "failed" });

  const sync = new WebAssembly.RuntimeError("stack overflow");
  const core2 = fakeCore();
  core2.pair = () => { throw sync; };
  const traps2 = [];
  startWorker(core2, "wss://relay.example", "https://app.example", () => {}, (e) => traps2.push(e));
  for (let i = 0; i < 4; i++) await tick();
  assert.deepEqual(traps2, [sync], "a synchronous trap too");

  const qrTrap = new WebAssembly.RuntimeError("memory access out of bounds");
  const core3 = fakeCore({ approve: false });
  core3.qrMatrix = async () => { throw qrTrap; };
  const traps3 = [];
  startWorker(core3, "wss://relay.example", "https://app.example", () => {}, (e) => traps3.push(e));
  for (let i = 0; i < 6; i++) await tick();
  assert.deepEqual(traps3, [qrTrap]);

  const core4 = fakeCore({ approve: false });
  core4.qrMatrix = async () => { throw new Error("bad text"); };
  const traps4 = [];
  startWorker(core4, "wss://relay.example", "https://app.example", () => {}, (e) => traps4.push(e));
  for (let i = 0; i < 6; i++) await tick();
  assert.deepEqual(traps4, [], "an ordinary rejection is no trap");
});

test("every_client_drop_says_locking_first", async () => {
  // (e) Whatever drops the client (the user's lock, unlink, reset, a protocol error while
  // pairing), the shell hears "locking" before the core's lock() runs, so it clears the
  // screen and arms its grace.
  const { core, out, h } = await boot();
  let release;
  core.client.lock = () => { core.calls.push(["lock"]); return new Promise((r) => { release = r; }); };
  const n = out.length;
  const p = h({ t: "lock" });
  await tick();
  assert.deepEqual(out.slice(n), [{ t: "locking" }]);
  release();
  await p;
  assert.deepEqual(out.slice(n), [{ t: "locking" }, { t: "state", state: "pair" }, { t: "pairState", state: "closed", reason: "locked" }]);

  // A malformed code after the session became the client (worker-initiated closeBy).
  const b = await boot();
  const m = b.out.length;
  b.core.sasNow("not-a-code");
  for (let i = 0; i < 4; i++) await tick();
  assert.deepEqual(b.out.slice(m).map((e) => e.t), ["locking", "state", "pairState"]);
  assert.deepEqual(b.out.at(-1), { t: "pairState", state: "closed", reason: "failed" });

  // Unlinked: its own event, then locking.
  const u = await boot();
  const k = u.out.length;
  u.core.emit({ type: "unlinked" });
  for (let i = 0; i < 4; i++) await tick();
  assert.deepEqual(u.out.slice(k).map((e) => e.t).slice(0, 2), ["unlinked", "locking"]);
});

// ---- startup-speed Task 3: pending outgoing texts ------------------------------------------
const TKN = "0123456789abcdef0123456789abcdef";

test("a_text_send_with_a_token_is_answered_after_its_message_and_the_token_never_reaches_the_core", async () => {
  const { core, out, h } = await boot();
  const n = out.length;
  await h({ t: "sendText", convId: "aci:1", text: "yo", token: TKN });
  // The stored message comes with the answer only (one render replaces the bubble).
  assert.deepEqual(out.slice(n).map((e) => e.t), ["textSendDone"]);
  assert.deepEqual(out.at(-1), { t: "textSendDone", convId: "aci:1", token: TKN,
    message: msg({ id: "me.2", outgoing: true, status: "sent", body: "yo" }) });
  const call = core.calls.find((c) => c[0] === "sendText");
  assert.ok(!JSON.stringify(call).includes(TKN), "not passed to the core");
  // Sent but not saved: still done (the note as before).
  core.client.sendText = async () => JSON.stringify({ message: msg({ id: "me.3", outgoing: true, status: "sent" }), syncOk: true, persistError: "disk" });
  const m = out.length;
  await h({ t: "sendText", convId: "aci:1", text: "yo", token: TKN });
  assert.deepEqual(out.slice(m).map((e) => e.t), ["error", "textSendDone"]);
});

test("a_failed_text_send_with_a_token_answers_failed_with_the_fixed_text_only", async () => {
  const { core, out, h } = await boot();
  const cases = [
    [new Error("not-member"), "not-member", ""],
    [new Error("network error: connect to relay.example failed"), "failed", "network error"],
    [new Error("storage error: /secret/path"), "failed", "send failed"],
  ];
  for (const [err, code, message] of cases) {
    core.client.sendText = async () => { throw err; };
    const n = out.length;
    await h({ t: "sendText", convId: "aci:1", text: "x", token: TKN });
    assert.deepEqual(out.slice(n), [{ t: "textSendFailed", convId: "aci:1", token: TKN, code, message }], "no separate error");
  }
  // Without a token the old error stays.
  core.client.sendText = async () => { throw new Error("not-member"); };
  await h({ t: "sendText", convId: "aci:1", text: "x" });
  assert.deepEqual(out.at(-1), { t: "error", where: "send", code: "not-member", message: "" });
});

test("text_sends_reach_the_core_one_at_a_time_in_order", async () => {
  const { core, out, h } = await boot();
  const started = [];
  const finish = [];
  core.client.sendText = (c, t) => {
    started.push(t);
    return new Promise((res) => finish.push(() => res(JSON.stringify({
      message: msg({ id: "me." + t, outgoing: true, status: "sent", body: t }), syncOk: true, persistError: null }))));
  };
  const a = h({ t: "sendText", convId: "aci:1", text: "1", token: TKN });
  const b = h({ t: "sendText", convId: "aci:1", text: "2", token: TKN.replace("0", "1") });
  for (let i = 0; i < 4; i++) await tick();
  assert.deepEqual(started, ["1"], "the second waits for the first");
  finish[0]();
  await a;
  for (let i = 0; i < 4; i++) await tick();
  assert.deepEqual(started, ["1", "2"]);
  finish[1]();
  await b;
  assert.deepEqual(out.filter((e) => e.t === "textSendDone").map((e) => e.token), [TKN, TKN.replace("0", "1")]);
});

test("a_text_send_waiting_behind_another_is_dropped_by_a_lock", async () => {
  const { core, out, h } = await boot();
  const started = [];
  let finish = null;
  core.client.sendText = (c, t) => {
    started.push(t);
    return new Promise((res) => { finish = () => res(JSON.stringify({ message: msg({ id: "me.1", outgoing: true, status: "sent", body: t }), syncOk: true, persistError: null })); });
  };
  const a = h({ t: "sendText", convId: "aci:1", text: "1", token: TKN });
  const b = h({ t: "sendText", convId: "aci:1", text: "2", token: TKN.replace("0", "1") });
  for (let i = 0; i < 4; i++) await tick();
  const n = out.length;
  await h({ t: "lock" });
  finish();
  await a;
  await b;
  for (let i = 0; i < 4; i++) await tick();
  assert.deepEqual(started, ["1"], "the waiting one never reaches the core");
  assert.equal(out.slice(n).some((e) => e.t === "textSendDone" || e.t === "textSendFailed" || e.t === "messages"), false);
});

test("the_core_event_of_a_tokened_send_is_held_and_comes_with_its_answer", async () => {
  const { core, out, h } = await boot();
  const ours = msg({ id: "me.5", outgoing: true, status: "sent", body: "yo" });
  const transcript = msg({ id: "me.4", outgoing: true, status: "sent", body: "from the phone" });
  let finish = null;
  core.client.sendText = () => new Promise((res) => { finish = res; });
  const n = out.length;
  const a = h({ t: "sendText", convId: "aci:1", text: "yo", token: TKN });
  for (let i = 0; i < 4; i++) await tick();
  core.emit({ type: "messageAdded", message: ours });
  core.emit({ type: "messageAdded", message: transcript });
  // An incoming message and another chat's are not held.
  core.emit({ type: "messageAdded", message: msg({ id: "b.1", body: "hi" }) });
  core.emit({ type: "messageAdded", message: msg({ id: "me.9", convId: "aci:2", outgoing: true, status: "sent" }) });
  const shown = out.slice(n).filter((e) => e.t === "messages").flatMap((e) => e.items.map((m) => m.id));
  // Only what could be this send's record is held: a transcript of another text passes at once.
  assert.deepEqual(shown, ["me.4", "b.1", "me.9"], "nothing of ours before the answer");
  finish(JSON.stringify({ message: ours, syncOk: true, persistError: null }));
  await a;
  assert.deepEqual(out.at(-1), { t: "textSendDone", convId: "aci:1", token: TKN, message: ours }, "ours only in the answer");
  assert.equal(out.filter((e) => e.t === "messages" && e.items.some((m) => m.id === "me.5")).length, 0);
});

test("a_recorded_failure_answers_with_its_stored_record", async () => {
  const { core, out, h } = await boot();
  const rec = msg({ id: "me.6", outgoing: true, status: "failed", body: "offline" });
  core.client.sendText = async () => {
    core.emit({ type: "messageAdded", message: rec });
    throw Object.assign(new Error("network error: relay gone"), { recordId: "me.6" });
  };
  const n = out.length;
  await h({ t: "sendText", convId: "aci:1", text: "offline", token: TKN });
  assert.deepEqual(out.slice(n), [{ t: "textSendFailed", convId: "aci:1", token: TKN, code: "failed", message: "network error", record: rec }]);
});

test("held_core_events_are_dropped_by_a_lock", async () => {
  const { core, out, h } = await boot();
  let finish = null;
  core.client.sendText = () => new Promise((res) => { finish = res; });
  const a = h({ t: "sendText", convId: "aci:1", text: "yo", token: TKN });
  for (let i = 0; i < 4; i++) await tick();
  core.emit({ type: "messageAdded", message: msg({ id: "me.5", outgoing: true, status: "sent", body: "yo" }) });
  const n = out.length;
  await h({ t: "lock" });
  finish(JSON.stringify({ message: msg({ id: "me.5", outgoing: true, status: "sent", body: "yo" }), syncOk: true, persistError: null }));
  await a;
  for (let i = 0; i < 4; i++) await tick();
  assert.equal(out.slice(n).some((e) => e.t === "messages" || e.t === "textSendDone"), false);
});

test("two_identical_texts_that_both_fail_each_get_their_own_record_by_id", async () => {
  const { core, out, h } = await boot();
  const rec = (id) => msg({ id, outgoing: true, status: "failed", body: "same" });
  let n = 0;
  core.client.sendText = async () => {
    n += 1;
    const id = "me." + (10 + n);
    // A same-looking record that is not this send's comes first (e.g. one being retried).
    core.emit({ type: "messageAdded", message: rec("me.0" + n) });
    core.emit({ type: "messageAdded", message: rec(id) });
    throw Object.assign(new Error("network error: x"), { recordId: id });
  };
  const t1 = TKN, t2 = TKN.replace("0", "1");
  const start = out.length;
  await Promise.all([
    h({ t: "sendText", convId: "aci:1", text: "same", token: t1 }),
    h({ t: "sendText", convId: "aci:1", text: "same", token: t2 }),
  ]);
  const answers = out.slice(start).filter((e) => e.t === "textSendFailed");
  assert.deepEqual(answers.map((e) => [e.token, e.record?.id]), [[t1, "me.11"], [t2, "me.12"]]);
  // The others are shown as the core's events; nothing twice.
  const shown = out.slice(start).filter((e) => e.t === "messages").flatMap((e) => e.items.map((m) => m.id));
  assert.deepEqual(shown, ["me.01", "me.02"]);
});

test("a_record_id_is_parsed_strictly", async () => {
  const { core, out, h } = await boot();
  const rec = msg({ id: "me.6", outgoing: true, status: "failed", body: "x" });
  for (const bad of [1, "", "x".repeat(LIMITS.id + 1), null, { id: "me.6" }]) {
    core.client.sendText = async () => {
      core.emit({ type: "messageAdded", message: rec });
      throw Object.assign(new Error("network error: x"), { recordId: bad });
    };
    const n = out.length;
    await h({ t: "sendText", convId: "aci:1", text: "x", token: TKN });
    const a = out.slice(n).find((e) => e.t === "textSendFailed");
    assert.equal(a.record, undefined, JSON.stringify(bad));
  }
  // A getter is never run.
  let ran = false;
  core.client.sendText = async () => {
    const e = new Error("network error: x");
    Object.defineProperty(e, "recordId", { get: () => { ran = true; return "me.6"; } });
    throw e;
  };
  await h({ t: "sendText", convId: "aci:1", text: "x", token: TKN });
  assert.equal(ran, false);
});

// ---- Task 3 fix round 1 ------------------------------------------------------------------
const held = (core, h, text, tail) => {
  let finish = null;
  core.client.sendText = () => new Promise((res, rej) => { finish = { res, rej }; });
  const run = h({ t: "sendText", convId: "aci:1", text, token: TKN });
  return { run, finish: () => finish, tail };
};

test("an_update_of_a_held_message_replaces_it_and_the_newest_copy_comes_with_done", async () => {
  const { core, out, h } = await boot();
  const added = msg({ id: "me.5", outgoing: true, status: "sent", body: "yo" });
  const updated = { ...added, status: "delivered" };
  const s = held(core, h, "yo");
  for (let i = 0; i < 4; i++) await tick();
  const n = out.length;
  core.emit({ type: "messageAdded", message: added });
  core.emit({ type: "messageUpdated", message: updated });
  assert.equal(out.slice(n).some((e) => e.t === "messages"), false, "the update of a held one is held too");
  // The core's answer is older than the held update: the held copy wins.
  s.finish().res(JSON.stringify({ message: added, syncOk: true, persistError: null }));
  await s.run;
  assert.deepEqual(out.slice(n), [{ t: "textSendDone", convId: "aci:1", token: TKN, message: updated }]);
});

test("an_update_of_a_held_record_replaces_it_on_the_failed_path", async () => {
  const { core, out, h } = await boot();
  const rec = msg({ id: "me.6", outgoing: true, status: "failed", body: "x" });
  const newer = { ...rec, ts: 7 };
  const s = held(core, h, "x");
  for (let i = 0; i < 4; i++) await tick();
  const n = out.length;
  core.emit({ type: "messageAdded", message: rec });
  core.emit({ type: "messageUpdated", message: newer });
  s.finish().rej(Object.assign(new Error("network error: y"), { recordId: "me.6" }));
  await s.run;
  assert.deepEqual(out.slice(n), [{ t: "textSendFailed", convId: "aci:1", token: TKN, code: "failed", message: "network error",
    record: newer }]);
});

test("records_that_cannot_be_this_send_pass_at_once", async () => {
  const { core, out, h } = await boot();
  const s = held(core, h, "yo");
  for (let i = 0; i < 4; i++) await tick();
  const n = out.length;
  const pass = [
    msg({ id: "me.1", outgoing: true, status: "sent", body: "other text" }),
    msg({ id: "me.2", outgoing: true, status: "failed", body: "yo", attachments: [{ index: 0, contentType: "image/png",
      fileName: null, size: 1, width: 1, height: 1, blurHash: null, caption: null, kept: false }] }),
    msg({ id: "me.3", outgoing: true, status: "delivered", body: "yo" }),
  ];
  for (const m of pass) core.emit({ type: "messageAdded", message: m });
  // An update of a message not held passes too.
  core.emit({ type: "messageUpdated", message: msg({ id: "me.4", outgoing: true, status: "read", body: "yo" }) });
  assert.deepEqual(out.slice(n).filter((e) => e.t === "messages").flatMap((e) => e.items.map((m) => m.id)), ["me.1", "me.2", "me.3", "me.4"]);
  s.finish().res(JSON.stringify({ message: msg({ id: "me.9", outgoing: true, status: "sent", body: "yo" }), syncOk: true, persistError: null }));
  await s.run;
});

test("an_overflowing_hold_passes_the_oldest_and_a_record_passed_already_drops_the_bubble", async () => {
  const { core, out, h } = await boot();
  const same = (id, status = "failed") => msg({ id, outgoing: true, status, body: "x" });
  // 1: the record is the newest: still held although LIMITS.pendingTexts others came first.
  let s = held(core, h, "x");
  for (let i = 0; i < 4; i++) await tick();
  let n = out.length;
  for (let i = 0; i < LIMITS.pendingTexts + 3; i++) core.emit({ type: "messageAdded", message: same("d." + i, "sent") });
  core.emit({ type: "messageAdded", message: same("me.6") });
  assert.equal(out.slice(n).some((e) => e.t === "messages" && e.items[0].id === "me.6"), false);
  s.finish().rej(Object.assign(new Error("network error: y"), { recordId: "me.6" }));
  await s.run;
  assert.equal(out.at(-1).record.id, "me.6");
  assert.equal(out.filter((e) => e.t === "messages" && e.items[0].id.startsWith("d.")).length, LIMITS.pendingTexts + 3, "none lost");
  // 2: the record came first and was passed on to make room: the answer says it was shown.
  s = held(core, h, "x");
  for (let i = 0; i < 4; i++) await tick();
  n = out.length;
  core.emit({ type: "messageAdded", message: same("me.7") });
  for (let i = 0; i < LIMITS.pendingTexts; i++) core.emit({ type: "messageAdded", message: same("e." + i, "sent") });
  s.finish().rej(Object.assign(new Error("network error: y"), { recordId: "me.7" }));
  await s.run;
  assert.deepEqual(out.at(-1), { t: "textSendFailed", convId: "aci:1", token: TKN, code: "failed", message: "network error", recordShown: true });
  assert.equal(out.slice(n).filter((e) => e.t === "messages" && e.items[0].id === "me.7").length, 1, "shown once");
});

// ---- Task 3 fix round 2 ------------------------------------------------------------------
test("a_held_message_removed_meanwhile_is_not_brought_back_by_done", async () => {
  const { core, out, h } = await boot();
  const ours = msg({ id: "me.5", outgoing: true, status: "sent", body: "yo" });
  const s = held(core, h, "yo");
  for (let i = 0; i < 4; i++) await tick();
  const n = out.length;
  core.emit({ type: "messageAdded", message: ours });
  core.emit({ type: "messageRemoved", convId: "aci:1", messageId: "me.5" });
  s.finish().res(JSON.stringify({ message: ours, syncOk: true, persistError: null }));
  await s.run;
  const after = out.slice(n);
  assert.deepEqual(after.at(-1), { t: "textSendDone", convId: "aci:1", token: TKN }, "done without the removed message");
  assert.equal(after.some((e) => e.t === "messages"), false, "never posted");
});

test("a_held_record_removed_meanwhile_leaves_a_plain_not_sent", async () => {
  const { core, out, h } = await boot();
  const rec = msg({ id: "me.6", outgoing: true, status: "failed", body: "x" });
  const s = held(core, h, "x");
  for (let i = 0; i < 4; i++) await tick();
  const n = out.length;
  core.emit({ type: "messageAdded", message: rec });
  core.emit({ type: "messageRemoved", convId: "aci:1", messageId: "me.6" });
  s.finish().rej(Object.assign(new Error("network error: y"), { recordId: "me.6" }));
  await s.run;
  assert.deepEqual(out.slice(n).at(-1), { t: "textSendFailed", convId: "aci:1", token: TKN, code: "failed", message: "network error" });
  assert.equal(out.slice(n).some((e) => e.t === "messages"), false);
});

// ---- Task 4: what notifications show (facts 6.13) ------------------------------------------

const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
const settle = async (n = 6) => { for (let i = 0; i < n; i++) await tick(); };

test("default_is_no_name_or_content", async () => {
  const { core, out } = await boot();
  assert.deepEqual(out.filter((e) => e.t === "notifyContent"), [{ t: "notifyContent", content: "count" }]);
  core.client.text = JSON.stringify({ title: "Bob", body: "never asked" });
  core.emit({ type: "messageAdded", message: msg({ id: "a.5" }) });
  assert.deepEqual(out.at(-1), { t: "incoming", convId: "aci:1", msgId: "a.5" }, "at once, the fixed text");
  await settle();
  assert.ok(!core.calls.some((c) => c[0] === "notificationText"), "the core is not asked");
  // Unreadable or not one of the three: the default.
  for (const stored of ["unreadable", "Name", 1, null]) {
    const c2 = fakeCore();
    c2.client.getNotifyContent = async () => { if (stored === "unreadable") throw new Error("notify content record: unknown record version 2"); return stored; };
    const o2 = [];
    startWorker(c2, "wss://relay.example", "https://app.example", (e) => o2.push(e));
    await settle();
    assert.deepEqual(o2.filter((e) => e.t === "notifyContent"), [{ t: "notifyContent", content: "count" }], String(stored));
  }
});

test("name_and_content_shows_text_per_desktop_rules", async () => {
  const core = fakeCore();
  core.client.content = "message";
  core.client.notify = true;
  const out = [];
  startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  assert.deepEqual(out.filter((e) => e.t === "notifyContent"), [{ t: "notifyContent", content: "message" }]);
  // In order, even when the first answer is slower.
  const answers = [];
  core.client.text = (c, m) => new Promise((res) => answers.push(() => res(JSON.stringify({ title: "Bob", body: "text of " + m }))));
  core.emit({ type: "messageAdded", message: msg({ id: "a.6" }) });
  core.emit({ type: "messageAdded", message: msg({ id: "a.7" }) });
  await settle();
  assert.deepEqual(core.calls.filter((c) => c[0] === "notificationText"), [["notificationText", "aci:1", "a.6", false]]);
  answers.shift()();
  await settle();
  answers.shift()();
  await settle();
  assert.deepEqual(out.filter((e) => e.t === "incoming"), [
    { t: "incoming", convId: "aci:1", msgId: "a.6", title: "Bob", body: "text of a.6" },
    { t: "incoming", convId: "aci:1", msgId: "a.7", title: "Bob", body: "text of a.7" },
  ]);
  // null, a bad answer or a failure: the fixed text (still notified).
  for (const t of [null, "{bad", JSON.stringify({ title: "Bob" }), () => Promise.reject(new Error("locked"))]) {
    core.client.text = t;
    const n = out.length;
    core.emit({ type: "messageAdded", message: msg({ id: "a.8" }) });
    await settle();
    assert.deepEqual(out.slice(n).filter((e) => e.t === "incoming"), [{ t: "incoming", convId: "aci:1", msgId: "a.8" }], String(t));
  }
});

test("reaction_notifications_follow_the_setting", async () => {
  const { core, out, h } = await boot();
  await h({ t: "setNotify", on: true });
  core.emit({ type: "reactionNotify", convId: "g:abc", messageId: "me.1" });
  assert.deepEqual(out.at(-1), { t: "incoming", convId: "g:abc", msgId: "me.1" });
  await h({ t: "setNotifyContent", content: "name" });
  core.client.text = JSON.stringify({ title: "Bob in Team", body: "New Message" });
  core.emit({ type: "reactionNotify", convId: "g:abc", messageId: "me.1" });
  await settle();
  assert.deepEqual(core.calls.filter((c) => c[0] === "notificationText").at(-1), ["notificationText", "g:abc", "me.1", true]);
  assert.deepEqual(out.at(-1), { t: "incoming", convId: "g:abc", msgId: "me.1", title: "Bob in Team", body: "New Message" });
});

test("setting_persists_in_vault_and_clears_on_lock", async () => {
  const { core, out, h } = await boot();
  await h({ t: "setNotify", on: true });
  await h({ t: "setNotifyContent", content: "message" });
  assert.deepEqual(core.calls.at(-1), ["setNotifyContent", "message"]);
  assert.deepEqual(out.at(-1), { t: "notifyContent", content: "message" });
  // A failed write reports the stored value.
  core.client.setNotifyContent = async () => { throw new Error("vault write failed"); };
  await h({ t: "setNotifyContent", content: "name" });
  assert.equal(out.at(-2).t, "error");
  assert.deepEqual(out.at(-1), { t: "notifyContent", content: "message" });
  // A text still being built when the session locks is never posted.
  let finish;
  core.client.text = () => new Promise((res) => { finish = res; });
  core.emit({ type: "messageAdded", message: msg({ id: "a.9" }) });
  await settle(2);
  await h({ t: "lock" });
  const n = out.length;
  finish(JSON.stringify({ title: "Bob", body: "after lock" }));
  await settle();
  assert.ok(!out.slice(n).some((e) => e.t === "incoming"), "dropped with the session");
  // Locked: nothing stored, nothing reported.
  const calls = core.calls.length;
  await h({ t: "setNotifyContent", content: "name" });
  assert.equal(core.calls.length, calls);
  assert.ok(!out.slice(n).some((e) => e.t === "notifyContent"));
});

test("incoming_stays_in_order_when_the_setting_changes", async () => {
  const core = fakeCore();
  core.client.content = "message";
  core.client.notify = true;
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  let finish;
  core.client.text = () => new Promise((res) => { finish = res; });
  core.emit({ type: "messageAdded", message: msg({ id: "a.10" }) });
  await settle(2);
  await h({ t: "setNotifyContent", content: "count" });
  core.emit({ type: "messageAdded", message: msg({ id: "a.11" }) });
  await settle();
  finish(JSON.stringify({ title: "Bob", body: "slow" }));
  await settle();
  assert.deepEqual(out.filter((e) => e.t === "incoming").map((e) => e.msgId), ["a.10", "a.11"],
    "a fixed-text notification never overtakes one still being built");
});

test("a_text_that_never_answers_does_not_hold_up_the_next_session", async () => {
  const core = fakeCore();
  core.client.content = "message";
  core.client.notify = true;
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  core.client.text = () => new Promise(() => {}); // never answers
  core.emit({ type: "messageAdded", message: msg({ id: "a.12" }) });
  await settle(2);
  await h({ t: "lock" });
  core.client.content = "count";
  const paired = h({ t: "pair" });
  await settle();
  const n = out.length;
  core.emit({ type: "messageAdded", message: msg({ id: "a.13" }) });
  assert.deepEqual(out.slice(n).filter((e) => e.t === "incoming"), [{ t: "incoming", convId: "aci:1", msgId: "a.13" }],
    "at once, not behind the old session's text");
  await paired;
});

test("nothing_to_notify_is_dropped_not_the_fixed_text", async () => {
  const core = fakeCore();
  core.client.content = "message";
  core.client.notify = true;
  const out = [];
  startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  // Deleted while its text was queued: the core says there is nothing (false).
  core.client.text = false;
  core.emit({ type: "messageAdded", message: msg({ id: "a.14" }) });
  await settle();
  assert.ok(!out.some((e) => e.t === "incoming"), "no notification at all");
  // null stays the fixed text; any other non-string too.
  core.client.text = null;
  core.emit({ type: "messageAdded", message: msg({ id: "a.15" }) });
  core.client.text = 0;
  await settle();
  core.emit({ type: "messageAdded", message: msg({ id: "a.16" }) });
  await settle();
  assert.deepEqual(out.filter((e) => e.t === "incoming").map((e) => e.msgId), ["a.15", "a.16"]);
});

// ---- Task 5: emoji recents and skin tone (facts 6.14) --------------------------------------

test("recents_persist_in_vault", async () => {
  const core = fakeCore();
  core.client.emoji = { skinTone: 3, recents: ["\u{1F525}"] };
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  // Read from the vault at unlock and posted with the other settings.
  assert.deepEqual(out.filter((e) => e.t === "emojiPrefs"), [{ t: "emojiPrefs", skinTone: 3, recents: ["\u{1F525}"] }]);
  // A use goes to the core (at once: no write before it), which answers the new settings.
  await h({ t: "useEmoji", emoji: "\u{1F44D}\u{1F3FD}" });
  assert.deepEqual(core.calls.filter((c) => c[0] === "updateEmoji"), [["updateEmoji", ["\u{1F44D}\u{1F3FD}"], undefined]]);
  assert.deepEqual(out.at(-1), { t: "emojiPrefs", skinTone: 3, recents: ["\u{1F44D}", "\u{1F525}"] });
  await h({ t: "setSkinTone", tone: 0 });
  assert.deepEqual(core.calls.at(-1), ["updateEmoji", [], 0]);
  assert.deepEqual(out.at(-1), { t: "emojiPrefs", skinTone: 0, recents: ["\u{1F44D}", "\u{1F525}"] });
  // A refused write reports the error and the settings as they were.
  core.client.updateEmoji = async () => { throw new Error("vault write failed"); };
  const before = out.filter((e) => e.t === "emojiPrefs").at(-1);
  await h({ t: "useEmoji", emoji: "\u{1F602}" });
  assert.equal(out.at(-2).t, "error");
  assert.deepEqual(out.at(-1), before);
  // Locked: nothing stored, nothing reported.
  await h({ t: "lock" });
  await settle();
  const calls = core.calls.length;
  const n = out.length;
  await h({ t: "useEmoji", emoji: "\u{1F602}" });
  await h({ t: "setSkinTone", tone: 2 });
  await settle();
  assert.equal(core.calls.length, calls);
  assert.ok(!out.slice(n).some((e) => e.t === "emojiPrefs"));
});

test("unreadable_emoji_prefs_read_as_none", async () => {
  for (const stored of ["{bad", JSON.stringify({ skinTone: 9, recents: [] }), JSON.stringify({ skinTone: null, recents: ["lol"] }), null]) {
    const core = fakeCore();
    core.client.getEmojiPrefs = async () => { if (stored === null) throw new Error("emoji record: unknown record version 2"); return stored; };
    const out = [];
    startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
    await settle();
    assert.deepEqual(out.filter((e) => e.t === "emojiPrefs"), [{ t: "emojiPrefs", skinTone: null, recents: [] }], String(stored));
  }
});

// Final review M6: at most one core write per EMOJI_WRITE_MS, the window's writes coalesced.
test("emoji_writes_are_rate_limited_and_coalesced_in_order", async () => {
  const { core, out, h } = await boot();
  const writes = () => core.calls.filter((c) => c[0] === "updateEmoji");
  // The first write goes at once.
  const t0 = Date.now();
  await h({ t: "useEmoji", emoji: "\u{1F600}" });
  assert.ok(Date.now() - t0 < EMOJI_WRITE_MS / 2);
  // A burst within the window: one more write, its uses in order (each once), the newest tone.
  const rest = [];
  for (const e of ["\u{1F603}", "\u{1F604}", "\u{1F603}", "\u{1F44D}\u{1F3FD}"]) rest.push(h({ t: "useEmoji", emoji: e }));
  rest.push(h({ t: "setSkinTone", tone: 1 }), h({ t: "setSkinTone", tone: 4 }));
  assert.equal(writes().length, 1, "nothing more until the window ends");
  await Promise.all(rest);
  assert.ok(Date.now() - t0 >= EMOJI_WRITE_MS - 20, "the second write waited for the window");
  assert.deepEqual(writes(), [
    ["updateEmoji", ["\u{1F600}"], undefined],
    ["updateEmoji", ["\u{1F604}", "\u{1F603}", "\u{1F44D}\u{1F3FD}"], 4],
  ]);
  assert.deepEqual(out.at(-1), { t: "emojiPrefs", skinTone: 4, recents: ["\u{1F44D}", "\u{1F603}", "\u{1F604}", "\u{1F600}"] });
  // Many distinct uses in one window: the newest 32 only (the rest would fall off anyway).
  const many = [...Array(40).keys()].map((i) => String.fromCodePoint(0x1f600 + i));
  await Promise.all(many.map((emoji) => h({ t: "useEmoji", emoji })));
  const last = writes().at(-1)[1];
  assert.deepEqual(last, many.slice(-32));
});

test("emoji_writes_wait_bounded_while_one_hangs", async () => {
  const { core, out, h } = await boot();
  const release = [];
  core.client.updateEmoji = (u, t) => { core.calls.push(["updateEmoji", JSON.parse(u), t]); return new Promise((res) => release.push(() => res(JSON.stringify({ skinTone: null, recents: [] })))); };
  void h({ t: "useEmoji", emoji: "\u{1F600}" });
  await sleep(10);
  for (let i = 0; i < 40; i++) void h({ t: "useEmoji", emoji: "\u{1F525}" });
  void h({ t: "setSkinTone", tone: 1 });
  await sleep(EMOJI_WRITE_MS + 50);
  // One runs; everything after it waits as one write.
  assert.equal(core.calls.filter((c) => c[0] === "updateEmoji").length, 1);
  release.shift()();
  await sleep(EMOJI_WRITE_MS + 50);
  assert.deepEqual(core.calls.filter((c) => c[0] === "updateEmoji").at(-1), ["updateEmoji", ["\u{1F525}"], 1]);
  release.shift()();
  await settle();
  assert.equal(out.filter((e) => e.t === "emojiPrefs").length, 1 + 2);
});

test("an_emoji_write_that_never_answers_does_not_hold_up_the_next_session", async () => {
  const core = fakeCore();
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  const hung = core.client.updateEmoji;
  core.client.updateEmoji = () => new Promise(() => {}); // never answers
  for (let i = 0; i < 40; i++) void h({ t: "useEmoji", emoji: "\u{1F525}" });
  await settle();
  await h({ t: "lock" });
  core.client.updateEmoji = hung;
  const paired = h({ t: "pair" });
  await settle();
  const n = out.length;
  await h({ t: "useEmoji", emoji: "\u{1F525}" });
  await settle();
  assert.deepEqual(out.slice(n).filter((e) => e.t === "emojiPrefs"), [{ t: "emojiPrefs", skinTone: null, recents: ["\u{1F525}"] }],
    "the new session writes at once, not behind the old one's");
  await paired;
});

test("open_errors_name_their_purpose_keep_errors_do_not", async () => {
  const { core, out, h } = await boot();
  for (const purpose of ["view", "save"]) {
    core.client.openAttachment = async () => { throw new Error("gone"); };
    await h({ t: "openAttachment", msgId: "a.1", index: 1, purpose, seq: 7 });
    assert.deepEqual(out.at(-1), { t: "attachmentError", msgId: "a.1", index: 1, code: "gone", purpose, seq: 7 });
  }
  core.client.keepAttachment = async () => { throw new Error("gone"); };
  await h({ t: "keepAttachment", msgId: "a.1", index: 1 });
  assert.deepEqual(out.at(-2), { t: "attachmentError", msgId: "a.1", index: 1, code: "gone" });
  // No session: the open's answer is tagged too.
  await h({ t: "lock" });
  await h({ t: "openAttachment", msgId: "a.1", index: 0, purpose: "save", seq: 7 });
  assert.deepEqual(out.at(-1), { t: "attachmentError", msgId: "a.1", index: 0, code: "network", purpose: "save", seq: 7 });
});

// ---- Final review T3b --------------------------------------------------------------------
test("a_message_passed_on_by_overflow_then_removed_is_not_brought_back", async () => {
  const { core, out, h } = await boot();
  const same = (id, status) => msg({ id, outgoing: true, status, body: "x" });
  // Done path: the stored message came first, was passed on to make room, then removed.
  let s = held(core, h, "x");
  for (let i = 0; i < 4; i++) await tick();
  core.emit({ type: "messageAdded", message: same("me.7", "sent") });
  for (let i = 0; i < LIMITS.pendingTexts; i++) core.emit({ type: "messageAdded", message: same("f." + i, "sent") });
  core.emit({ type: "messageRemoved", convId: "aci:1", messageId: "me.7" });
  s.finish().res(JSON.stringify({ message: same("me.7", "sent"), syncOk: true, persistError: null }));
  await s.run;
  assert.deepEqual(out.at(-1), { t: "textSendDone", convId: "aci:1", token: TKN }, "done without the removed message");
  // Failed path: a plain "Not sent", not "shown".
  s = held(core, h, "x");
  for (let i = 0; i < 4; i++) await tick();
  core.emit({ type: "messageAdded", message: same("me.8", "failed") });
  for (let i = 0; i < LIMITS.pendingTexts; i++) core.emit({ type: "messageAdded", message: same("g." + i, "sent") });
  core.emit({ type: "messageRemoved", convId: "aci:1", messageId: "me.8" });
  s.finish().rej(Object.assign(new Error("network error: y"), { recordId: "me.8" }));
  await s.run;
  assert.deepEqual(out.at(-1), { t: "textSendFailed", convId: "aci:1", token: TKN, code: "failed", message: "network error" });
});

// ---- Final review I1 ---------------------------------------------------------------------
const textCalls = (core) => core.calls.filter((c) => c[0] === "notificationText");

test("no_notification_text_is_built_while_notifications_are_off", async () => {
  const core = fakeCore();
  core.client.content = "message";
  core.client.notify = false;
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  core.client.text = JSON.stringify({ title: "Bob", body: "never asked" });
  core.emit({ type: "messageAdded", message: msg({ id: "a.20" }) });
  await settle();
  assert.equal(textCalls(core).length, 0, "the core is not asked");
  assert.deepEqual(out.filter((e) => e.t === "incoming"), [{ t: "incoming", convId: "aci:1", msgId: "a.20" }]);
  // Switched on: asked again.
  await h({ t: "setNotify", on: true });
  core.emit({ type: "messageAdded", message: msg({ id: "a.21" }) });
  await settle();
  assert.equal(textCalls(core).length, 1);
});

test("a_burst_builds_a_bounded_number_of_texts_and_keeps_order", async () => {
  const core = fakeCore();
  core.client.content = "message";
  core.client.notify = true;
  const out = [];
  startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  const answers = [];
  core.client.text = (c, m) => new Promise((res) => answers.push(() => res(JSON.stringify({ title: "Bob", body: "text of " + m }))));
  for (let i = 0; i < 50; i++) core.emit({ type: "messageAdded", message: msg({ id: "b." + i }) });
  // Another chat in between keeps its own slot (the shell may skip the open one).
  core.emit({ type: "messageAdded", message: msg({ id: "o.1", convId: "aci:2" }) });
  core.emit({ type: "messageAdded", message: msg({ id: "b.50" }) });
  await settle();
  while (answers.length > 0) { answers.shift()(); await settle(); }
  assert.ok(textCalls(core).length <= 3, String(textCalls(core).length));
  assert.deepEqual(out.filter((e) => e.t === "incoming").map((e) => e.msgId), ["b.0", "o.1", "b.50"],
    "the first in flight, then the newest of each chat in arrival order");
});

// ---- Final review M2 ---------------------------------------------------------------------
test("a_slow_text_send_in_one_chat_does_not_delay_another_chat", async () => {
  const { core, out, h } = await boot();
  const T2 = "b".repeat(32);
  let finishA;
  core.client.sendText = (c, t) => {
    core.calls.push(["sendText", c, t]);
    if (c === "aci:1" && t === "slow") return new Promise((res) => { finishA = () => res(JSON.stringify({ message: msg({ id: "me.a", outgoing: true, status: "sent", body: t }), syncOk: true, persistError: null })); });
    return Promise.resolve(JSON.stringify({ message: msg({ id: "me.b", convId: c, outgoing: true, status: "sent", body: t }), syncOk: true, persistError: null }));
  };
  const a = h({ t: "sendText", convId: "aci:1", text: "slow", token: TKN });
  const a2 = h({ t: "sendText", convId: "aci:1", text: "after slow", token: "c".repeat(32) });
  const b = h({ t: "sendText", convId: "aci:2", text: "fast", token: T2 });
  await b;
  assert.deepEqual(out.filter((e) => e.t === "textSendDone").map((e) => e.token), [T2], "chat B answered while A still sends");
  assert.deepEqual(core.calls.filter((c) => c[0] === "sendText").map((c) => c[2]), ["slow", "fast"], "A's second waits for A's first");
  finishA();
  await a;
  await a2;
  assert.deepEqual(core.calls.filter((c) => c[0] === "sendText").map((c) => c[2]), ["slow", "fast", "after slow"]);
});

// ---- Final review T7 ---------------------------------------------------------------------
test("an_open_echoes_its_request_number_and_one_without_is_refused", async () => {
  const { core, out, h } = await boot();
  await h({ t: "openAttachment", msgId: "a.1", index: 0, purpose: "view", seq: 41 });
  assert.equal(out.at(-1).seq, 41);
  const calls = core.calls.length;
  for (const seq of [undefined, -1, 1.5, "2"]) await h({ t: "openAttachment", msgId: "a.1", index: 0, purpose: "view", ...(seq === undefined ? {} : { seq }) });
  assert.equal(core.calls.length, calls, "refused before the core");
});

// ---- Re-review minors 3-5 ----------------------------------------------------------------
test("an_old_sessions_running_send_does_not_delay_the_new_session", async () => {
  const { core, out, h } = await boot();
  core.client.sendText = () => new Promise(() => {}); // the old session's send never answers
  void h({ t: "sendText", convId: "aci:1", text: "old", token: TKN });
  await settle();
  await h({ t: "lock" });
  const paired = h({ t: "pair" });
  await settle();
  core.client.sendText = async (c, t) => { core.calls.push(["sendText", c, t]); return JSON.stringify({ message: msg({ id: "me.n", outgoing: true, status: "sent", body: t }), syncOk: true, persistError: null }); };
  await h({ t: "sendText", convId: "aci:1", text: "new", token: "d".repeat(32) });
  assert.deepEqual(core.calls.filter((c) => c[0] === "sendText").map((c) => c[2]), ["new"]);
  assert.equal(out.at(-1).t, "textSendDone");
  await paired;
});

test("a_reset_answered_after_its_session_ended_is_marked_late", async () => {
  const { core, out, h } = await boot();
  let finish;
  core.client.resetData = () => new Promise((res) => { finish = res; });
  const p = h({ t: "resetData", confirm: "RESET" });
  await settle();
  await h({ t: "lock" });
  const n = out.length;
  finish();
  await p;
  assert.deepEqual(out.slice(n).filter((e) => e.t === "reset"), [{ t: "reset", ok: true, late: true }],
    "the outcome, but not as the current session's");
});

test("a_fixed_notification_queued_for_a_removed_message_is_dropped", async () => {
  const core = fakeCore();
  core.client.content = "message";
  core.client.notify = true;
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  let finish;
  core.client.text = () => new Promise((res) => { finish = res; });
  core.emit({ type: "messageAdded", message: msg({ id: "a.30" }) });
  await settle(2);
  await h({ t: "setNotifyContent", content: "count" });
  core.emit({ type: "messageAdded", message: msg({ id: "a.31", convId: "aci:2" }) });
  core.emit({ type: "messageAdded", message: msg({ id: "a.32", convId: "aci:3" }) });
  core.emit({ type: "messageRemoved", convId: "aci:2", messageId: "a.31" });
  core.emit({ type: "messageUpdated", message: msg({ id: "a.32", convId: "aci:3", body: "", deleted: true }) });
  finish(JSON.stringify({ title: "Bob", body: "slow" }));
  await settle();
  assert.deepEqual(out.filter((e) => e.t === "incoming").map((e) => e.msgId), ["a.30"]);
});

test("switching_on_waits_for_the_content_write_sent_before_it", async () => {
  // The bell sends content "count", then on: the old content is never in force with the switch on.
  const { core, out, h } = await boot();
  await h({ t: "setNotifyContent", content: "message" });
  core.client.text = JSON.stringify({ title: "Bob", body: "secret" });
  let finish;
  core.client.setNotifyContent = (c) => new Promise((res) => { finish = () => { core.client.content = c; res(); }; });
  const n = out.length;
  const a = h({ t: "setNotifyContent", content: "count" });
  const b = h({ t: "setNotify", on: true });
  await settle();
  assert.equal(core.calls.filter((c) => c[0] === "setNotify").length, 0, "not stored on yet");
  core.emit({ type: "messageAdded", message: msg({ id: "a.1" }) });
  await settle();
  assert.deepEqual(out.slice(n).filter((e) => e.t === "notifySetting"), []);
  finish();
  await a;
  await b;
  core.emit({ type: "messageAdded", message: msg({ id: "a.2" }) });
  await settle();
  const after = out.slice(n).filter((e) => e.t === "notifyContent" || e.t === "notifySetting");
  assert.deepEqual(after, [{ t: "notifyContent", content: "count" }, { t: "notifySetting", on: true }]);
  assert.deepEqual(core.calls.filter((c) => c[0] === "notificationText"), [], "no text was ever built");
  assert.ok(out.slice(n).filter((e) => e.t === "incoming").every((e) => e.title === undefined && e.body === undefined));
});

test("a_failed_content_write_keeps_notifications_off", async () => {
  const { core, out, h } = await boot();
  await h({ t: "setNotifyContent", content: "message" });
  core.client.setNotifyContent = async () => { throw new Error("vault write failed"); };
  const a = h({ t: "setNotifyContent", content: "count" });
  const b = h({ t: "setNotify", on: true });
  await a;
  await b;
  assert.equal(core.calls.filter((c) => c[0] === "setNotify").length, 0);
  assert.deepEqual(out.filter((e) => e.t === "notifySetting").at(-1), { t: "notifySetting", on: false });
  // Off is never held back, and a later good write lets it switch on.
  await h({ t: "setNotify", on: false });
  assert.deepEqual(core.calls.at(-1), ["setNotify", false]);
  core.client.setNotifyContent = async (c) => { core.client.content = c; };
  await h({ t: "setNotifyContent", content: "count" });
  await h({ t: "setNotify", on: true });
  assert.deepEqual(core.calls.at(-1), ["setNotify", true]);
});

test("a_switch_off_wins_over_a_switch_on_still_waiting_for_its_content", async () => {
  const { core, out, h } = await boot();
  let finish;
  core.client.setNotifyContent = () => new Promise((res) => { finish = res; });
  const a = h({ t: "setNotifyContent", content: "count" });
  const b = h({ t: "setNotify", on: true });
  await h({ t: "setNotify", on: false });
  finish();
  await a;
  await b;
  assert.deepEqual(core.calls.filter((c) => c[0] === "setNotify"), [["setNotify", false]]);
  assert.deepEqual(out.filter((e) => e.t === "notifySetting").at(-1), { t: "notifySetting", on: false });
});

test("a_content_write_that_throws_at_once_keeps_notifications_off", async () => {
  const { core, out, h } = await boot();
  await h({ t: "setNotifyContent", content: "message" });
  core.client.setNotifyContent = () => { throw new Error("trap"); };
  const n = out.length;
  const a = h({ t: "setNotifyContent", content: "count" });
  const b = h({ t: "setNotify", on: true });
  await Promise.allSettled([a, b]);
  await a; // handled: no rejection escapes
  assert.equal(core.calls.filter((c) => c[0] === "setNotify").length, 0);
  assert.deepEqual(out.slice(n).filter((e) => e.t === "notifyContent"), [{ t: "notifyContent", content: "message" }], "the bell is answered");
  assert.deepEqual(out.slice(n).filter((e) => e.t === "notifySetting").at(-1), { t: "notifySetting", on: false });
});

test("a_superseded_switch_on_that_finishes_late_is_dropped", async () => {
  const { core, out, h } = await boot();
  let finish;
  core.client.setNotify = (on) => on ? new Promise((res) => { finish = res; }) : Promise.resolve();
  const a = h({ t: "setNotify", on: true });
  await settle(); // the on write is in flight
  await h({ t: "setNotify", on: false });
  const n = out.length;
  finish();
  await a;
  assert.deepEqual(out.slice(n), [], "nothing reported");
  core.emit({ type: "messageAdded", message: msg({ id: "a.1" }) });
  core.client.text = JSON.stringify({ title: "Bob", body: "secret" });
  await h({ t: "setNotifyContent", content: "message" });
  core.emit({ type: "messageAdded", message: msg({ id: "a.2" }) });
  await settle();
  assert.deepEqual(core.calls.filter((c) => c[0] === "notificationText"), [], "the worker's setting stayed off");
});

test("a_failed_content_write_with_notifications_on_switches_them_off", async () => {
  const { core, out, h } = await boot();
  await h({ t: "setNotify", on: true });
  core.client.setNotifyContent = async () => { throw new Error("vault write failed"); };
  const a = h({ t: "setNotifyContent", content: "count" });
  const b = h({ t: "setNotify", on: true });
  await a;
  await b;
  assert.deepEqual(core.calls.filter((c) => c[0] === "setNotify"), [["setNotify", true], ["setNotify", false]]);
  assert.deepEqual(out.filter((e) => e.t === "notifySetting").at(-1), { t: "notifySetting", on: false });
});

for (const [name, write] of [["failed", async () => { throw new Error("x"); }], ["hung", () => new Promise(() => {})]]) {
  test(`a_${name}_content_write_of_an_ended_session_does_not_hold_up_the_next`, async () => {
    const { core, h } = await boot();
    core.client.setNotifyContent = write;
    void h({ t: "setNotifyContent", content: "count" });
    await settle();
    await h({ t: "lock" });
    void h({ t: "pair" });
    await settle();
    const n = core.calls.length;
    void h({ t: "setNotify", on: true });
    await settle();
    assert.deepEqual(core.calls.slice(n).filter((c) => c[0] === "setNotify"), [["setNotify", true]]);
  });
}

test("hidden_conversation_update_posts_conversation_removed", async () => {
  const core = fakeCore();
  core.client.content = "message";
  core.client.notify = true;
  const out = [];
  startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  // A notification text is being built; the hidden chat's one waits behind it.
  let finish;
  core.client.text = () => new Promise((res) => { finish = res; });
  core.emit({ type: "messageAdded", message: msg({ id: "a.40", convId: "aci:2" }) });
  await settle(2);
  core.emit({ type: "messageAdded", message: msg({ id: "a.41" }) });
  const n = out.length;
  // A pending update of the chat goes with it; another chat's stays.
  const other = { ...conv, id: "aci:3" };
  core.emit({ type: "conversationUpdated", conversation: { ...conv, unread: 9 } });
  core.emit({ type: "conversationUpdated", conversation: other });
  core.emit({ type: "conversationUpdated", conversation: { ...conv, lastTs: 0, unread: 0, hidden: true } });
  await Promise.resolve();
  assert.deepEqual(out.slice(n), [
    { t: "conversations", items: [other] },
    { t: "conversationRemoved", convId: "aci:1" },
  ]);
  core.client.text = JSON.stringify({ title: "Bob", body: "x" });
  finish(JSON.stringify({ title: "Bob", body: "first" }));
  await settle();
  assert.deepEqual(out.filter((e) => e.t === "incoming").map((e) => e.msgId), ["a.40"], "its queued notification is dropped");
  // A new message brings it back as a plain conversation.
  const m = out.length;
  core.emit({ type: "conversationUpdated", conversation: { ...conv, lastTs: 7 } });
  await Promise.resolve();
  assert.deepEqual(out.slice(m), [{ t: "conversations", items: [{ ...conv, lastTs: 7 }] }]);
});

test("note_to_self_flag_passes_from_the_core_to_the_renderer", async () => {
  const core = fakeCore();
  const out = [];
  startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  const n = out.length;
  const mine = { ...conv, id: "aci:9", title: "Note to Self", noteToSelf: true };
  core.emit({ type: "conversationUpdated", conversation: mine });
  // A flag other than exactly true is dropped with the update.
  core.emit({ type: "conversationUpdated", conversation: { ...mine, noteToSelf: false } });
  await Promise.resolve();
  assert.deepEqual(out.slice(n), [{ t: "conversations", items: [mine] }]);
});

test("pinned_passes_through_and_unpin_drops_it", async () => {
  const core = fakeCore();
  const out = [];
  startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  const n = out.length;
  core.emit({ type: "conversationUpdated", conversation: { ...conv, pinned: 1 } });
  await Promise.resolve();
  // Unpinned on the phone: the core's update has no index, nor has the renderer's.
  core.emit({ type: "conversationUpdated", conversation: conv });
  await Promise.resolve();
  assert.deepEqual(out.slice(n), [
    { t: "conversations", items: [{ ...conv, pinned: 1 }] },
    { t: "conversations", items: [conv] },
  ]);
  assert.equal(Object.hasOwn(out.at(-1).items[0], "pinned"), false);
  // A placeholder (a pinned contact with no chat), then unpinned: its row goes.
  const m = out.length;
  const ph = { ...conv, id: "aci:5", title: "Cleo", lastTs: 0, unread: 0, pinned: 0 };
  core.emit({ type: "conversationUpdated", conversation: ph });
  await Promise.resolve();
  const { pinned: _p, ...unpinned } = ph;
  core.emit({ type: "conversationUpdated", conversation: { ...unpinned, hidden: true } });
  await Promise.resolve();
  assert.deepEqual(out.slice(m), [
    { t: "conversations", items: [ph] },
    { t: "conversationRemoved", convId: "aci:5" },
  ]);
  // An index out of range is dropped as any malformed conversation.
  const k = out.length;
  core.emit({ type: "conversationUpdated", conversation: { ...conv, pinned: 40 } });
  await Promise.resolve();
  for (let i = 0; i < 3; i++) await tick();
  assert.deepEqual(out.slice(k), []);
});

test("conversation_removed_only_for_chats_posted_this_session", async () => {
  // Final review M4: a chat the list left out (hidden at load) is not the renderer's; a
  // later hidden update of it posts nothing (no id beyond those it was given).
  const { core, out } = await boot();
  const n = out.length;
  const never = { ...conv, id: "aci:7", lastTs: 0, unread: 0, hidden: true };
  core.emit({ type: "conversationUpdated", conversation: never });
  core.emit({ type: "conversationUpdated", conversation: { ...never, id: "g:00" } });
  await Promise.resolve();
  for (let i = 0; i < 3; i++) await tick();
  assert.deepEqual(out.slice(n), []);
  // Once posted (a new message lists it), its removal is posted.
  core.emit({ type: "conversationUpdated", conversation: { ...never, hidden: undefined, lastTs: 5 } });
  await Promise.resolve();
  core.emit({ type: "conversationUpdated", conversation: never });
  await Promise.resolve();
  assert.deepEqual(out.slice(n), [
    { t: "conversations", items: [{ ...conv, id: "aci:7", unread: 0, lastTs: 5 }] },
    { t: "conversationRemoved", convId: "aci:7" },
  ]);
  // The listed chat of this session ("aci:1", from the load) is removed as before.
  const m = out.length;
  core.emit({ type: "conversationUpdated", conversation: { ...conv, lastTs: 0, unread: 0, hidden: true } });
  await Promise.resolve();
  assert.deepEqual(out.slice(m), [{ t: "conversationRemoved", convId: "aci:1" }]);
});

test("hidden_with_non_true_value_is_rejected", async () => {
  const { core, out } = await boot();
  const n = out.length;
  for (const hidden of [false, null, 1, "true", {}]) {
    core.emit({ type: "conversationUpdated", conversation: { ...conv, hidden } });
  }
  // Not a conversation either: the parsed shape never carries the key.
  core.emit({ type: "conversationUpdated", conversation: { ...conv, hidden: true, extra: 1 } });
  core.emit({ type: "conversationUpdated", conversation: { hidden: true } });
  await Promise.resolve();
  for (let i = 0; i < 3; i++) await tick();
  assert.deepEqual(out.slice(n), []);
});

test("conversation_removed_is_posted_once_until_listed_again", async () => {
  const { core, out } = await boot();
  const n = out.length;
  const gone = { ...conv, lastTs: 0, unread: 0, hidden: true };
  // A hidden chat's later updates (auto-keep, a read) post nothing more.
  core.emit({ type: "conversationUpdated", conversation: gone });
  core.emit({ type: "conversationUpdated", conversation: { ...gone, autoKeep: true } });
  await Promise.resolve();
  assert.deepEqual(out.slice(n), [{ t: "conversationRemoved", convId: "aci:1" }]);
  // Listed again by a new message, then deleted again: posted again.
  core.emit({ type: "conversationUpdated", conversation: { ...conv, lastTs: 9 } });
  await Promise.resolve();
  core.emit({ type: "conversationUpdated", conversation: gone });
  await Promise.resolve();
  assert.deepEqual(out.slice(n + 1), [
    { t: "conversations", items: [{ ...conv, lastTs: 9 }] },
    { t: "conversationRemoved", convId: "aci:1" },
  ]);
});

test("voice_reaches_the_core_as_json", async () => {
  const { core, out, h } = await boot();
  const got = [];
  core.client.sendAttachment = async (...args) => { got.push(args.slice(9)); throw new Error("bad voice note"); };
  await h(sendCmd({ fileName: null, caption: null, width: 0, height: 0, voice: { waveform: [0, 128, 255], durationS: 1.5 }, replyTo: "a.1" }));
  assert.deepEqual(got[0], ["a.1", null, null, JSON.stringify({ waveform: [0, 128, 255], durationS: 1.5 })]);
  assert.deepEqual(out.at(-1), { t: "attachmentSendFailed", convId: "aci:1", error: "bad voice note", notSaved: false });
  // Any other file: null in the voice slot (the core's plain attachment path).
  await h(sendCmd());
  assert.deepEqual(got[1], [null, null, null, null]);
});

// ---- voice notes, final review fixes ----

const voiceCmd = (over = {}) => sendCmd({ fileName: null, caption: null, width: 0, height: 0,
  voice: { waveform: [0, 128, 255], durationS: 1.5 }, ...over });
const lockedFor = (convId) => ({ t: "attachmentSendFailed", convId, error: "locked", notSaved: false });

test("a_voice_send_with_no_session_is_answered_as_locked", async () => {
  // Final review I1: the shell's strip waits for an answer; a dropped voice send is refused.
  const { core, out, h } = await boot();
  await h({ t: "lock" });
  const n = out.length;
  const cmd = voiceCmd();
  await h(cmd);
  assert.deepEqual(out.slice(n), [lockedFor("aci:1")]);
  assert.deepEqual([...new Uint8Array(cmd.bytes)], [0, 0, 0], "zero-filled");
  // Any other file with no session: as before (the renderer's queue has its own lock handling).
  await h(sendCmd());
  assert.equal(out.length, n + 1);
  assert.ok(!core.calls.some((c) => c[0] === "sendAttachment"));
});

test("a_voice_send_of_a_locked_session_is_answered_before_the_lock", async () => {
  // The lock forgets the session's sends; the shell's voice send in flight is answered then,
  // before the locked state (so no late answer of an old session can reach a new one).
  for (const settleLate of ["res", "rej"]) {
    const { core, out, h } = await boot();
    const sends = sendFake(core);
    const done = h(voiceCmd());
    await tick();
    const other = h(sendCmd({ convId: "g:01" }));
    await tick();
    const n = out.length;
    await h({ t: "lock" });
    const after = out.slice(n);
    const i = after.findIndex((e) => e.t === "attachmentSendFailed");
    const s = after.findIndex((e) => e.t === "state");
    assert.deepEqual(after[i], lockedFor("aci:1"), settleLate);
    assert.ok(s > i, `${settleLate}: before the locked state`);
    assert.equal(after.filter((e) => e.t === "attachmentSendFailed").length, 1, "the renderer's send: as before");
    const m = out.length;
    if (settleLate === "res") sends[0].settle.res("{}");
    else sends[0].settle.rej(new Error("network"));
    sends[1].settle.rej(new Error("network"));
    await done;
    await other;
    assert.equal(out.length, m, `${settleLate}: the late result posts nothing more`);
  }
});

test("a_finished_voice_send_is_not_answered_again_by_a_lock", async () => {
  const { core, out, h } = await boot();
  const sends = sendFake(core);
  const done = h(voiceCmd());
  await tick();
  sends[0].settle.rej(new Error("network"));
  await done;
  const n = out.length;
  await h({ t: "lock" });
  assert.ok(!out.slice(n).some((e) => e.t === "attachmentSendFailed"));
});

// ---- typing indicators (Task 4) ---------------------------------------------------------------

const TYPER = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

test("worker_forwards_typing_and_never_notifies", async () => {
  const { core, out } = await boot();
  let n = out.length;
  core.emit({ type: "typing", convId: "g:abc", sender: TYPER, on: true });
  assert.deepEqual(out.slice(n), [{ t: "typing", convId: "g:abc", sender: TYPER, on: true }]);
  n = out.length;
  core.emit({ type: "typing", convId: "aci:1", sender: TYPER, on: false });
  assert.deepEqual(out.slice(n), [{ t: "typing", convId: "aci:1", sender: TYPER, on: false }]);
  // Malformed: nothing at all (no typing, no incoming, no error).
  n = out.length;
  for (const bad of [
    { type: "typing", convId: "g:abc", sender: TYPER, on: 1 },
    { type: "typing", convId: "g:abc", sender: TYPER.toUpperCase(), on: true },
    { type: "typing", convId: "g:abc", sender: "<img src=x onerror=alert(1)>", on: true },
    { type: "typing", convId: "", sender: TYPER, on: true },
    { type: "typing", convId: "g:abc", sender: TYPER, on: true, title: "x" },
    { type: "typing", convId: "g:abc", sender: TYPER },
  ]) core.emit(bad);
  await tick();
  assert.deepEqual(out.slice(n), []);
  assert.deepEqual(out.filter((e) => e.t === "incoming"), [], "typing never notifies");
});

test("worker_drops_typing_of_an_old_generation", async () => {
  const { core, out, h } = await boot();
  const emitOld = core.emit; // the old session's event sink
  await h({ t: "lock" });
  await tick();
  const n = out.length;
  emitOld({ type: "typing", convId: "g:abc", sender: TYPER, on: true });
  emitOld({ type: "typing", convId: "g:abc", sender: TYPER, on: false });
  await tick();
  assert.deepEqual(out.slice(n), [], "late typing of a locked session is not posted");
});

test("worker_passes_composing_for_the_open_chat_only", async () => {
  const { core, h, out } = await boot();
  const composings = () => core.calls.filter((c) => c[0] === "composing");
  // Nothing is open yet.
  await h({ t: "composing", convId: "aci:1", hasText: true });
  assert.deepEqual(composings(), []);
  await h({ t: "openConversation", convId: "aci:1" });
  await h({ t: "composing", convId: "aci:1", hasText: true });
  await h({ t: "composing", convId: "aci:1", hasText: false });
  assert.deepEqual(composings(), [["composing", "aci:1", true], ["composing", "aci:1", false]]);
  await h({ t: "composing", convId: "other", hasText: true });
  await h({ t: "composing", convId: "aci:1", hasText: "yes" }); // malformed
  assert.equal(composings().length, 2, "another chat or a malformed command: no call");
  // A rejection is dropped (no error post, no throw).
  core.client.composing = async () => { core.calls.push(["composing", "rejected"]); throw new Error("vault: x"); };
  const before = out.length;
  await h({ t: "composing", convId: "aci:1", hasText: true });
  await tick();
  assert.equal(composings().length, 3);
  assert.deepEqual(out.slice(before), [], "a failed composing posts nothing");
  core.client.composing = async (c, x) => { core.calls.push(["composing", c, x]); };
  await h({ t: "closeConversation" });
  await h({ t: "composing", convId: "aci:1", hasText: true });
  assert.equal(composings().length, 3, "closed: no call");
  // An open of an old generation does not count after a lock.
  await h({ t: "openConversation", convId: "aci:1" });
  await h({ t: "lock" });
  await h({ t: "composing", convId: "aci:1", hasText: true });
  assert.equal(composings().length, 3, "locked: no call");
});

// ---- call notices (Task 6) ---------------------------------------------------------------------

const NONE = { ringerName: null, others: [], othersCount: 0 };
const coreRing = (convId, kind = "audio") => ({ type: "callRinging", convId, ring: { kind, ...NONE } });
const ringings = (out) => out.filter((e) => e.t === "ringing");

test("ring_events_become_one_full_ringing_list", async () => {
  const { core, out, h } = await boot();
  let n = out.length;
  core.emit(coreRing("a"));
  core.emit({ type: "callRinging", convId: "g:b", ring: { kind: "group", ringerName: "Ann", others: ["Bo"], othersCount: 1 } });
  // Each ring gets the worker's own opaque number (final review M3): 1, 2, … in this session.
  const g = { convId: "g:b", kind: "group", ringerName: "Ann", others: ["Bo"], othersCount: 1, seq: 2 };
  assert.deepEqual(out.slice(n), [
    { t: "ringing", calls: [{ convId: "a", kind: "audio", seq: 1 }] },
    { t: "ringing", calls: [{ convId: "a", kind: "audio", seq: 1 }, g] },
  ]);
  // A new ring in a ringing chat replaces it in place, with a new number; an end removes it.
  n = out.length;
  core.emit(coreRing("a", "video"));
  core.emit({ type: "callRingEnded", convId: "a" });
  assert.deepEqual(out.slice(n), [
    { t: "ringing", calls: [{ convId: "a", kind: "video", seq: 3 }, g] },
    { t: "ringing", calls: [g] },
  ]);
  // The same ring again (the chat's older ring after a Decline looks the same): a new number,
  // so the list differs and the renderer sees that the chat's ring changed.
  n = out.length;
  core.emit({ type: "callRinging", convId: "g:b", ring: { kind: "group", ringerName: "Ann", others: ["Bo"], othersCount: 1 } });
  assert.deepEqual(out.slice(n), [{ t: "ringing", calls: [{ ...g, seq: 4 }] }]);
  // Every posted list passes the boundary's strict parser.
  for (const e of ringings(out)) assert.deepEqual(P.parseWorkerEvent(e), e);
  // Malformed, unknown ends and call ids: nothing at all.
  n = out.length;
  for (const bad of [
    { ...coreRing("c"), callId: "42" },
    { type: "callRinging", convId: "c", ring: { kind: "audio", ...NONE, ringId: "9" } },
    { type: "callRinging", convId: "c", ring: { kind: "busy", ...NONE } },
    { type: "callRingEnded", convId: "nobody" },
    { type: "callRingEnded", convId: "g:b", callId: "1" },
  ]) core.emit(bad);
  assert.deepEqual(out.slice(n), []);
  // At most MAX_RINGS chats: a 17th is dropped, and so is its end.
  for (let i = 0; i < 20; i++) core.emit(coreRing("r" + i));
  assert.equal(ringings(out).at(-1).calls.length, 16);
  n = out.length;
  core.emit({ type: "callRingEnded", convId: "r19" });
  assert.deepEqual(out.slice(n), []);
  // Nothing about a ring notifies.
  assert.deepEqual(out.filter((e) => e.t === "incoming"), []);
  // A lock ends every ring: an empty list, and a late event of the old session posts nothing.
  const emitOld = core.emit;
  n = out.length;
  await h({ t: "lock" });
  await tick();
  assert.deepEqual(ringings(out.slice(n)), [{ t: "ringing", calls: [] }]);
  n = out.length;
  emitOld(coreRing("a"));
  await tick();
  assert.deepEqual(ringings(out.slice(n)), []);
});

test("call_lines_never_notify_or_send_receipts", async () => {
  // Review Focus 5: a call line arrives as messageAdded; at every level (the "count" one posts
  // without asking the core) it is shown and never an incoming post or a text request.
  const line = (id) => msg({ id, body: "", status: "read", call: { group: false, video: false, incoming: true, status: "missed" } });
  for (const content of ["count", "name", "message"]) {
    const core = fakeCore();
    core.client.content = content;
    core.client.notify = true;
    core.client.text = JSON.stringify({ title: "Bob", body: "never asked" });
    const out = [];
    startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
    await settle();
    core.emit({ type: "messageAdded", message: line("p.1") });
    core.emit({ type: "messageUpdated", message: line("p.1") });
    await settle();
    const shown = out.filter((e) => e.t === "messages");
    assert.equal(shown.length, 2, content);
    assert.deepEqual(shown[0].items[0].call, { group: false, video: false, incoming: true, status: "missed" });
    assert.deepEqual(out.filter((e) => e.t === "incoming"), [], content);
    assert.equal(textCalls(core).length, 0, content);
    // Nothing is sent for it: no read mark, no receipt path.
    assert.ok(!core.calls.some((c) => c[0] === "markConversationRead"), content);
    // An ordinary message still notifies.
    core.emit({ type: "messageAdded", message: msg({ id: "a.9" }) });
    await settle();
    assert.equal(out.filter((e) => e.t === "incoming").length, 1, content);
  }
});

test("decline_goes_to_the_core_and_fails_with_fixed_codes", async () => {
  const { core, out, h } = await boot();
  const declines = [];
  let answer = async () => null;
  core.client.declineCall = (c) => { declines.push(c); return answer(c); };
  await h({ t: "declineCall", convId: "a" });
  assert.deepEqual(declines, ["a"]);
  assert.deepEqual(out.filter((e) => e.t === "declineFailed"), [], "success posts nothing (the ring ends by its event)");
  for (const [msg_, code] of [["no call", "no call"], ["locked", "locked"], ["send failed", "send failed"],
    ["vault: aci 0a1b secret", "send failed"], [null, "send failed"]]) {
    answer = async () => { throw msg_ === null ? "x" : new Error(msg_); };
    const n = out.length;
    await h({ t: "declineCall", convId: "a" });
    assert.deepEqual(out.slice(n), [{ t: "declineFailed", convId: "a", code }]);
  }
  // Malformed: never reaches the core.
  await h({ t: "declineCall", convId: "a", callId: "1" });
  assert.equal(declines.length, 6);
  // Locked: answered "locked" without a core.
  await h({ t: "lock" });
  await tick();
  const n = out.length;
  await h({ t: "declineCall", convId: "a" });
  assert.deepEqual(out.slice(n).filter((e) => e.t === "declineFailed"), [{ t: "declineFailed", convId: "a", code: "locked" }]);
  assert.equal(declines.length, 6);
});

/** List chats `ids` in the worker's current list (as the core's conversationUpdated does). */
async function listChats(core, ...ids) {
  for (const id of ids) core.emit({ type: "conversationUpdated", conversation: { ...conv, id, title: id } });
  for (let i = 0; i < 2; i++) await tick();
}

test("pin_goes_to_the_core_and_fails_with_fixed_codes", async () => {
  const { core, out, h } = await boot();
  await listChats(core, "a");
  const pins = () => core.calls.filter((c) => c[0] === "setPinned");
  const failed = () => out.filter((e) => e.t === "pinFailed");
  await h({ t: "pinChat", convId: "a" });
  await h({ t: "unpinChat", convId: "a" });
  assert.deepEqual(pins(), [["setPinned", "a", true], ["setPinned", "a", false]]);
  assert.deepEqual(failed(), [], "no failure (the core's conversationUpdated shows the pin)");
  // Final review 9: each resolved request answers a fixed pinDone (no pin state), whatever the
  // core resolved it with.
  assert.deepEqual(out.filter((e) => e.t === "pinDone"), [{ t: "pinDone", convId: "a" }, { t: "pinDone", convId: "a" }]);
  const answer = core.client.setPinned;
  for (const [reason, code] of [["full", "full"], ["unavailable", "unavailable"], ["locked", "locked"],
    ["failed", "failed"], ["x", "failed"], ["pin: full", "failed"], [null, "failed"]]) {
    core.client.setPinned = async (c, p) => {
      await answer(c, p);
      throw reason === null ? "full" : new Error(reason);
    };
    for (const [t, pinned] of [["pinChat", true], ["unpinChat", false]]) {
      const n = out.length;
      await h({ t, convId: "a" });
      assert.deepEqual(out.slice(n), [{ t: "pinFailed", convId: "a", pinned, code }], `${t} ${reason}: no pinDone`);
    }
  }
  assert.equal(pins().length, 16);
  // Malformed: never reaches the core.
  await h({ t: "pinChat", convId: "a", pinned: true });
  await h({ t: "unpinChat", convId: "" });
  assert.equal(pins().length, 16);
  // Locked: answered "locked" without a core.
  await h({ t: "lock" });
  await tick();
  const n = out.length;
  await h({ t: "pinChat", convId: "a" });
  await h({ t: "unpinChat", convId: "b" });
  assert.deepEqual(out.slice(n).filter((e) => e.t === "pinFailed"), [
    { t: "pinFailed", convId: "a", pinned: true, code: "locked" },
    { t: "pinFailed", convId: "b", pinned: false, code: "locked" },
  ]);
  assert.equal(pins().length, 16);
});

test("a_second_pin_request_while_one_runs_is_dropped", async () => {
  const { core, out, h } = await boot();
  await listChats(core, "a", "b");
  const calls = [];
  const answers = [];
  core.client.setPinned = (c, p) => { calls.push([c, p]); return new Promise((res, rej) => answers.push({ res, rej })); };
  const first = h({ t: "pinChat", convId: "a" });
  await tick();
  assert.deepEqual(calls, [["a", true]]);
  // The same chat again, either way: no second call, no post.
  await h({ t: "pinChat", convId: "a" });
  await h({ t: "unpinChat", convId: "a" });
  assert.deepEqual(calls, [["a", true]]);
  // Another chat is not held up.
  const other = h({ t: "pinChat", convId: "b" });
  await tick();
  assert.deepEqual(calls, [["a", true], ["b", true]]);
  answers[0].res(null);
  await first;
  answers[1].rej(new Error("full"));
  await other;
  assert.deepEqual(out.filter((e) => e.t === "pinFailed"), [{ t: "pinFailed", convId: "b", pinned: true, code: "full" }]);
  // Answered: the next request is called.
  const next = h({ t: "unpinChat", convId: "a" });
  await tick();
  assert.deepEqual(calls.at(-1), ["a", false]);
  answers[2].rej(new Error("unavailable"));
  await next;
  // A failure frees the chat as well.
  const again = h({ t: "unpinChat", convId: "a" });
  await tick();
  assert.equal(calls.length, 4);
  answers[3].res(null);
  await again;
});

test("pin_answer_after_lock_is_dropped", async () => {
  const { core, out, h } = await boot();
  await listChats(core, "a");
  const answers = [];
  core.client.setPinned = () => new Promise((res, rej) => answers.push({ res, rej }));
  const running = h({ t: "pinChat", convId: "a" });
  await tick();
  assert.equal(answers.length, 1);
  await h({ t: "lock" });
  await tick();
  answers[0].rej(new Error("locked"));
  await running;
  await tick();
  assert.deepEqual(out.filter((e) => e.t === "pinFailed"), [], "the old session's answer posts nothing");
  // A success of the old session posts no pinDone either.
  const paired = h({ t: "pair" });
  for (let i = 0; i < 6; i++) await tick();
  await paired;
  await listChats(core, "a");
  const second = h({ t: "pinChat", convId: "a" });
  await tick();
  await h({ t: "lock" });
  await tick();
  answers[1].res(null);
  await second;
  await tick();
  assert.deepEqual(out.filter((e) => e.t === "pinDone"), [], "the old session's success posts nothing");
});

test("an_old_sessions_pin_answer_never_frees_the_new_sessions_request", async () => {
  // Review M1: the in-flight set is per generation, and an old answer's finally leaves the new one alone.
  const { core, out, h } = await boot();
  await listChats(core, "a");
  const answers = [];
  core.client.setPinned = () => new Promise((res, rej) => answers.push({ res, rej }));
  const old = h({ t: "pinChat", convId: "a" });
  await tick();
  assert.equal(answers.length, 1);
  await h({ t: "lock" });
  const paired = h({ t: "pair" }); // the next session
  for (let i = 0; i < 6; i++) await tick();
  await paired;
  await listChats(core, "a");
  const fresh = h({ t: "pinChat", convId: "a" });
  await tick();
  assert.equal(answers.length, 2, "the new session is not held up by the old request");
  answers[0].res(null);
  await old;
  await h({ t: "pinChat", convId: "a" });
  assert.equal(answers.length, 2, "the old answer did not free the new request");
  answers[1].res(null);
  await fresh;
  const third = h({ t: "pinChat", convId: "a" });
  await tick();
  assert.equal(answers.length, 3, "answered: the next request is called");
  answers[2].res(null);
  await third;
  assert.deepEqual(out.filter((e) => e.t === "pinFailed"), []);
  // Only the new session's two answers posted pinDone (answers[0] was the old session's).
  assert.deepEqual(out.filter((e) => e.t === "pinDone"), [{ t: "pinDone", convId: "a" }, { t: "pinDone", convId: "a" }]);
});

test("a_resolved_unpin_of_the_removed_open_chat_answers_pin_done", async () => {
  // Final review 9 (N2): the removed chat's conversationUpdated is dropped (it stays removed),
  // so the resolved unpin answers pinDone, which carries no pin state.
  const { core, out, h } = await boot();
  await listChats(core, "a");
  core.emit({ type: "conversationUpdated", conversation: { ...conv, id: "a", title: "a", lastTs: 0, unread: 0, hidden: true, pinned: 0 } });
  for (let i = 0; i < 2; i++) await tick();
  const n = out.length;
  core.client.setPinned = async () => {
    core.emit({ type: "conversationUpdated", conversation: { ...conv, id: "a", title: "a", lastTs: 0, unread: 0, hidden: true } });
    return null;
  };
  await h({ t: "unpinChat", convId: "a" });
  for (let i = 0; i < 2; i++) await tick();
  assert.deepEqual(out.slice(n), [{ t: "pinDone", convId: "a" }], "only pinDone: the removed chat is not posted");
});

test("only_a_listed_chat_is_pinned_but_any_may_be_unpinned", async () => {
  // Review M2 (ruling): a pin needs an id of the worker's current list; an unpin does not (the
  // account may still hold that pin).
  const { core, out, h } = await boot();
  await listChats(core, "a");
  const pins = () => core.calls.filter((c) => c[0] === "setPinned");
  const failed = () => out.filter((e) => e.t === "pinFailed");
  // Never listed: pin refused as "failed" without the core; unpin goes to the core.
  await h({ t: "pinChat", convId: "stranger" });
  assert.deepEqual(pins(), []);
  assert.deepEqual(failed(), [{ t: "pinFailed", convId: "stranger", pinned: true, code: "failed" }]);
  await h({ t: "unpinChat", convId: "stranger" });
  assert.deepEqual(pins(), [["setPinned", "stranger", false]]);
  // Listed: pinned.
  await h({ t: "pinChat", convId: "a" });
  assert.deepEqual(pins().at(-1), ["setPinned", "a", true]);
  // Removed on the phone (hidden): pin refused, unpin still allowed.
  core.emit({ type: "conversationUpdated", conversation: { ...conv, id: "a", title: "a", lastTs: 0, unread: 0, hidden: true } });
  for (let i = 0; i < 2; i++) await tick();
  assert.ok(out.some((e) => e.t === "conversationRemoved" && e.convId === "a"));
  await h({ t: "pinChat", convId: "a" });
  assert.equal(pins().length, 2);
  assert.deepEqual(failed().at(-1), { t: "pinFailed", convId: "a", pinned: true, code: "failed" });
  await h({ t: "unpinChat", convId: "a" });
  assert.deepEqual(pins().at(-1), ["setPinned", "a", false]);
  // Listed again: pinnable again.
  await listChats(core, "a");
  await h({ t: "pinChat", convId: "a" });
  assert.deepEqual(pins().at(-1), ["setPinned", "a", true]);
  assert.equal(pins().length, 4);
  // The list loaded at unlock counts as listed too.
  await h({ t: "pinChat", convId: "aci:1" });
  assert.deepEqual(pins().at(-1), ["setPinned", "aci:1", true]);
  assert.equal(failed().length, 2);
});

// pin-bug: a list read before a storage sync's commit must not undo that sync's update.
test("a_conversation_update_during_the_list_load_is_not_undone_by_the_older_list", async () => {
  const core = fakeCore();
  const self = { ...conv, id: "aci:9", title: "Note to Self", noteToSelf: true };
  // The core read the list (Note to Self not pinned yet) before the sync committed the pins,
  // and answers only after the sync's conversationUpdated.
  let answer;
  core.client.conversations = () => new Promise((r) => { answer = () => r(JSON.stringify([self])); });
  const out = [];
  startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  core.emit({ type: "conversationUpdated", conversation: { ...self, pinned: 0 } });
  await Promise.resolve();
  answer();
  await settle();
  const posts = out.filter((e) => e.t === "conversations");
  const last = posts.flatMap((e) => e.items).filter((c) => c.id === "aci:9").at(-1);
  assert.equal(last.pinned, 0, `the renderer's last copy of Note to Self lost its pin: ${JSON.stringify(posts)}`);
});

test("a_group_send_state_repost_during_the_list_load_survives_it", async () => {
  // Final review 6+7: the group's copy from before the load (connect) is older than the list's.
  // A refresh during the load reposts only its sendState: the list's newer fields stay, and the
  // waiting state ("Loading group…", then "unavailable" on a failure) survives the list.
  for (const fails of [false, true]) {
    const core = fakeCore();
    const old = { ...gconv("loading"), title: "Old", unread: 0 };
    const newer = { ...gconv("loading"), title: "New", unread: 2, lastTs: 9 };
    core.client.connect = async (cb) => {
      cb(JSON.stringify({ type: "conversationUpdated", conversation: old }));
      cb(JSON.stringify({ type: "conversationUpdated", conversation: { ...old, sendState: "unavailable" } }));
    };
    let answer;
    core.client.conversations = () => new Promise((r) => { answer = () => r(JSON.stringify([newer])); });
    let refreshed;
    core.client.refreshGroup = () => new Promise((res, rej) => { refreshed = () => (fails ? rej(new Error("group state: no server time")) : res("fetched")); });
    const out = [];
    const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
    await settle();
    assert.ok(answer, "the list load is pending");
    // A failed refresh before the load ends: shown unavailable; the Retry reposts "loading".
    core.client.refreshGroup = async () => { throw new Error("group state: no server time"); };
    await h({ t: "refreshGroup", convId: "g:abc" });
    core.client.refreshGroup = () => new Promise((res, rej) => { refreshed = () => (fails ? rej(new Error("group state: no server time")) : res("fetched")); });
    const running = h({ t: "refreshGroup", convId: "g:abc" });
    await settle();
    assert.equal(lastConv(out).sendState, "loading", "Loading group… while it runs");
    if (fails) { refreshed(); await running; await settle(); assert.equal(lastConv(out).sendState, "unavailable"); }
    answer();
    await settle();
    const listed = out.filter((e) => e.t === "conversations" && e.complete === true).at(-1).items.find((c) => c.id === "g:abc");
    assert.equal(listed.sendState, fails ? "unavailable" : "loading", `${fails}: the repost's state survives the list`);
    assert.equal(listed.title, "New", `${fails}: the list's newer fields stay`);
    assert.equal(listed.unread, 2, `${fails}`);
    if (!fails) { refreshed(); await running; }
  }
});

test("a_chat_hidden_during_the_list_load_stays_removed", async () => {
  const core = fakeCore();
  const self = { ...conv, id: "aci:9", title: "Note to Self", noteToSelf: true };
  // The core read the list before the chat was deleted on the phone, and answers only after
  // the sync's hidden conversationUpdated.
  let answer;
  core.client.conversations = () => new Promise((r) => { answer = () => r(JSON.stringify([self])); });
  const out = [];
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  await settle();
  core.emit({ type: "conversationUpdated", conversation: { ...self, hidden: true } });
  await Promise.resolve();
  answer();
  await settle();
  const posts = out.filter((e) => e.t === "conversations");
  assert.ok(posts.length > 0 && posts.at(-1).complete === true, `the list load ended: ${JSON.stringify(posts)}`);
  assert.ok(!posts.some((e) => e.items.some((c) => c.id === "aci:9")), `the older list brought the hidden chat back: ${JSON.stringify(posts)}`);
  // Later updates of the hidden chat (a read, auto-keep) bring nothing back either.
  core.emit({ type: "conversationUpdated", conversation: { ...self, hidden: true, unread: 0 } });
  await settle();
  assert.ok(!out.some((e) => e.t === "conversations" && e.items.some((c) => c.id === "aci:9")), "no later post brings it back");
  // Not listed: not pinnable (Task 3's listed() gate).
  await h({ t: "pinChat", convId: "aci:9" });
  assert.deepEqual(core.calls.filter((c) => c[0] === "setPinned"), []);
  assert.deepEqual(out.filter((e) => e.t === "pinFailed"), [{ t: "pinFailed", convId: "aci:9", pinned: true, code: "failed" }]);
});
