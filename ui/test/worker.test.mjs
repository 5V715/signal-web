// SPDX-License-Identifier: AGPL-3.0-only
import { test } from "node:test";
import assert from "node:assert/strict";
import { startWorker, qrRows, PAGE_SIZE } from "../build/worker-logic.js";
import { LIMITS } from "../build/protocol.js";

const tick = () => new Promise((r) => setTimeout(r, 0));
const conv = { id: "aci:1", kind: "direct", title: "Lena", lastTs: 5, unread: 2, autoKeep: false };
const msg = (over = {}) => ({ id: "a.1", convId: "aci:1", sender: "a", ts: 1, body: "hi", outgoing: false, status: "received", attachments: [], ...over });

function fakeCore({ linked = true, approve = true, sas = "123456", script = true } = {}) {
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
    confirmSas: async () => { calls.push(["confirmSas"]); },
    cancelPairing: async () => { calls.push(["cancelPairing"]); },
    free: () => calls.push(["free"]),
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
  const h = startWorker(core, "wss://relay.example", "https://app.example", (e) => out.push(e));
  for (let i = 0; i < 4; i++) await tick();
  return { core, out, h };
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

test("unlinked_clears_screen_before_lock_completes", async () => {
  const { core, out } = await boot();
  core.client.lock = () => { core.calls.push(["lock"]); return new Promise(() => {}); }; // never resolves
  core.emit({ type: "unlinked" });
  await tick();
  assert.deepEqual(out.slice(-3), [
    { t: "unlinked" },
    { t: "state", state: "pair" },
    { t: "pairState", state: "closed", reason: "locked" },
  ]);
  assert.ok(core.calls.some((c) => c[0] === "lock"), "lock still requested");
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
  assert.deepEqual(out.at(-1), { t: "messages", convId: "aci:1", items: [msg()], append: true }, "foreign conv filtered");
  await h({ t: "loadMore", convId: "aci:1", before: 1 });
  assert.deepEqual(core.calls.at(-1), ["messages", "aci:1", 1, PAGE_SIZE]);
  assert.equal(out.at(-1).append, false);
  await h({ t: "sendText", convId: "aci:1", text: "yo" });
  assert.deepEqual(out.at(-1).items[0].body, "yo");
});

test("oversized_body_is_truncated_not_dropped", async () => {
  const { core, out } = await boot();
  core.emit({ type: "messageAdded", message: msg({ body: "a".repeat(LIMITS.body + 10) }) });
  assert.equal(out.at(-1).items[0].body.length, LIMITS.body);
});

test("linking_shows_qr_then_chats", async () => {
  const { core, out, h } = await boot({ linked: false });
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
  const p = h({ t: "startLinking", deviceName: "d" });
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
  assert.deepEqual(out.slice(-3), [
    { t: "unlinked" },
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
  const first = h({ t: "startLinking", deviceName: "d" });
  await tick();
  core.scan("sgnl://linkdevice?uuid=x&pub_key=y");
  await tick();
  await h({ t: "lock" }); // QR still shown; the old link never settles here
  assert.deepEqual(out.at(-1), { t: "pairState", state: "closed", reason: "locked" });
  await h({ t: "pair" });
  for (let i = 0; i < 4; i++) await tick();
  assert.deepEqual(out.at(-1), { t: "state", state: "link" });
  const second = h({ t: "startLinking", deviceName: "d" });
  await tick();
  assert.equal(core.calls.filter((c) => c[0] === "startLinking").length, 2, "re-pair can link");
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
