// SPDX-License-Identifier: AGPL-3.0-only
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom.mjs";

const SIG = "ab12cd34ef56" + "0".repeat(52);
const OTHER = "99aa88bb77cc" + "1".repeat(52);
let S;
before(async () => {
  installDom();
  S = await import("../build/shell-app.js");
});


function fakeEnv({ lock = true, integrity = async () => ({ version: 7, channel: "release", signer: SIG }) } = {}) {
  const { document } = installDom();
  const env = {
    doc: document,
    deviceName: "signal-web (Test)",
    clock: 0,
    now: () => env.clock,
    workers: [], renderers: [], opened: [], lostCb: null, alertCb: null,
    acquireLock: async (onLost) => { env.lostCb = onLost; return lock; },
    checkIntegrity: async (onAlert, onRefused) => { env.alertCb = onAlert; env.refusedCb = onRefused; return integrity(); },
    spawnWorker(onEvent) {
      const w = { sent: [], terminated: false, emit: (e) => onEvent(e), post: (c) => w.sent.push(c), terminate: () => { w.terminated = true; } };
      env.workers.push(w);
      return w;
    },
    mountRenderer(onAction) {
      const r = {
        got: [], transfers: [], destroyed: false, act: (a) => onAction(a),
        post: (u, transfer) => { r.got.push(u); r.transfers.push(transfer); },
        destroy: () => { r.destroyed = true; },
      };
      env.renderers.push(r);
      return r;
    },
    openWindow: (u) => env.opened.push(u),
    blobs: [], revoked: [], clicks: [],
    objectUrls: {
      create: (b) => { env.blobs.push(b); return "blob:shell/" + env.blobs.length; },
      revoke: (u) => env.revoked.push(u),
    },
  };
  // Record clicks on the download anchors the shell creates.
  const create = document.createElement.bind(document);
  document.createElement = (name) => {
    const el = create(name);
    if (name === "a") el.click = () => env.clicks.push({ href: el.getAttribute("href"), download: el.getAttribute("download"), attached: el.isConnected, revokedBefore: env.revoked.length });
    return el;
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
  assert.deepEqual(r.got[0], { t: "release", version: 7, channel: "release", signer: SIG });
  w.emit({ t: "state", state: "pair" });
  assert.deepEqual(screens(r), ["pair"]);
  env.alertCb({ type: "integrity-alert" });
  assert.equal(h.screen, "integrityAlert");
  assert.deepEqual(w.sent.at(-1), { t: "lock" });
  assert.ok(r.destroyed, "renderer (and its pairing screen) removed");
  r.act({ t: "retryPair" });
  assert.ok(!w.sent.some((c) => c.t === "pair"), "pairing refused");
  w.emit({ t: "state", state: "pair" }); // lock acknowledged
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

test("retry_pair_is_forwarded_once_after_a_close", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "pair" });
  r.act({ t: "retryPair" }); // still pairing: nothing to retry
  assert.deepEqual(w.sent, []);
  w.emit({ t: "pairState", state: "closed", reason: "denied" });
  r.act({ t: "retryPair" });
  r.act({ t: "retryPair" }); // double click
  assert.deepEqual(w.sent, [{ t: "pair" }]);
});

test("confirm_forwarded_only_on_compare_screen", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "pairState", state: "pairing" });
  // No code shown yet: nothing to confirm or cancel.
  r.act({ t: "confirmSas" });
  r.act({ t: "cancelPairing" });
  assert.deepEqual(w.sent, []);
  w.emit({ t: "pairSas", sas: "123456" });
  w.emit({ t: "pairState", state: "awaitingApproval" });
  r.act({ t: "confirmSas", sas: "000000" }); // extra fields are dropped
  assert.deepEqual(w.sent, [{ t: "confirmSas" }]);
  r.act({ t: "cancelPairing" });
  assert.deepEqual(w.sent, [{ t: "confirmSas" }, { t: "cancelPairing" }]);
  // Once closed: no more.
  w.emit({ t: "pairState", state: "closed", reason: "denied" });
  r.act({ t: "confirmSas" });
  r.act({ t: "cancelPairing" });
  assert.equal(w.sent.length, 2);
  // A new pairing: code needed again before confirming.
  r.act({ t: "retryPair" });
  w.emit({ t: "pairState", state: "pairing" });
  r.act({ t: "confirmSas" });
  assert.deepEqual(w.sent.at(-1), { t: "pair" });
  // Not on other screens.
  w.emit({ t: "pairSas", sas: "123456" });
  w.emit({ t: "state", state: "chats" });
  r.act({ t: "confirmSas" });
  r.act({ t: "cancelPairing" });
  assert.deepEqual(w.sent.at(-1), { t: "pair" });
});

test("pair_events_reach_the_renderer_only_on_the_pair_screen", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  const modules = Array.from({ length: 21 }, () => Array(21).fill(false));
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "pairState", state: "pairing" });
  w.emit({ t: "pairOffer", size: 21, modules });
  w.emit({ t: "pairSas", sas: "123456" });
  w.emit({ t: "pairSas", sas: "12345x" }); // invalid: dropped
  w.emit({ t: "pairState", state: "awaitingApproval" });
  assert.deepEqual(r.got.slice(1).map((u) => u.t === "screen" ? "screen:" + u.screen : u.t === "pairState" ? "pairState:" + u.state : u.t), [
    "screen:pair", "pairState:pairing", "pairOffer", "pairSas", "pairState:awaitingApproval",
  ]);
  w.emit({ t: "state", state: "chats" });
  const n = r.got.length;
  w.emit({ t: "pairSas", sas: "654321" });
  w.emit({ t: "pairState", state: "closed", reason: "locked" });
  assert.equal(r.got.length, n, "late pairing events are not forwarded to the chats screen");
});

test("invalid_actions_are_dropped_by_the_shell", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  for (const bad of [null, "lock", { t: "lock", x: { toString: 1 } }.x, { t: "unlock", passphrase: "p", create: false },
    { t: "sendText", convId: "c" }, { t: "openConversation", id: 1 }, { t: "eval", code: "1" },
    { t: "submitPassphrase", value: "pw" }]) r.act(bad);
  assert.deepEqual(w.sent, []);
  w.emit({ t: "conversations", items: [{ id: "c1", kind: "direct", title: "A", lastTs: 1, unread: 0, autoKeep: false }] });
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
  r.act({ t: "retryPair" });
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
  w.emit({ t: "state", state: "pair" });
  assert.ok(first.destroyed, "renderer that showed messages is discarded before the pair screen");
  const second = env.renderers[1];
  assert.deepEqual(screens(second), ["pair"]);
  assert.deepEqual(second.got[0], { t: "release", version: 7, channel: "release", signer: SIG });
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
  // a second openLink while the dialog is open is ignored (no swapping under the cursor)
  r.act({ t: "openLink", url: "https://evil.example/" });
  assert.equal(env.doc.querySelectorAll("[role=dialog]").length, 1);
  assert.ok(!env.doc.querySelector("[role=dialog]").textContent.includes("evil.example"));
  // "Open" is disabled for the first LINK_OPEN_DELAY_MS (no click-through)
  const open = dialog.querySelector("button.open");
  assert.equal(S.LINK_OPEN_DELAY_MS, 500);
  assert.equal(open.disabled, true);
  open.dispatchEvent(new env.doc.defaultView.Event("click"));
  assert.deepEqual(env.opened, [], "early click ignored");
  await new Promise((res) => setTimeout(res, S.LINK_OPEN_DELAY_MS + 50));
  assert.equal(open.disabled, false);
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

const convs = (...ids) => ({ t: "conversations", items: ids.map((id) => ({ id, kind: "direct", title: id, lastTs: 1, unread: 0, autoKeep: false })) });

test("actions_for_unknown_conversations_are_dropped", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("known"));
  // a compromised renderer naming arbitrary service ids gets nowhere
  r.act({ t: "openConversation", id: "attacker-aci" });
  r.act({ t: "sendText", convId: "attacker-aci", text: "exfil" });
  r.act({ t: "loadMore", convId: "attacker-aci", before: 1 });
  assert.deepEqual(w.sent, []);
  // known, but not the open conversation: sendText / loadMore dropped
  r.act({ t: "sendText", convId: "known", text: "x" });
  r.act({ t: "loadMore", convId: "known", before: 1 });
  assert.deepEqual(w.sent, []);
  r.act({ t: "openConversation", id: "known" });
  r.act({ t: "sendText", convId: "known", text: "x" });
  assert.deepEqual(w.sent, [{ t: "openConversation", convId: "known" }, { t: "sendText", convId: "known", text: "x" }]);
  // conversations announced later become known
  w.emit(convs("later"));
  r.act({ t: "openConversation", id: "later" });
  assert.deepEqual(w.sent.at(-1), { t: "openConversation", convId: "later" });
  // after lock, nothing is known any more
  r.act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "state", state: "chats" });
  const n = w.sent.length;
  env.renderers.at(-1).act({ t: "openConversation", id: "known" });
  assert.equal(w.sent.length, n);
});

test("send_text_is_rate_limited", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  r.act({ t: "openConversation", id: "c" });
  const sends = () => w.sent.filter((c) => c.t === "sendText").length;
  for (let i = 0; i < 20; i++) r.act({ t: "sendText", convId: "c", text: "m" + i });
  assert.equal(sends(), 5, "burst of 5");
  env.clock += 200; // +1 token at 5/s
  for (let i = 0; i < 5; i++) r.act({ t: "sendText", convId: "c", text: "n" + i });
  assert.equal(sends(), 6);
  env.clock += 10_000; // refill caps at the burst size
  for (let i = 0; i < 20; i++) r.act({ t: "sendText", convId: "c", text: "o" + i });
  assert.equal(sends(), 11);
});

test("rate_limited_send_is_reported_to_the_renderer", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  r.act({ t: "openConversation", id: "c" });
  for (let i = 0; i < 6; i++) r.act({ t: "sendText", convId: "c", text: "m" });
  assert.deepEqual(r.got.at(-1), { t: "error", where: "send", code: "failed", message: "sending too fast, message dropped" });
});

test("unlinked_shows_notice_on_the_fresh_pair_screen", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "unlinked" });
  w.emit({ t: "state", state: "pair" });
  assert.ok(env.renderers[0].destroyed);
  const fresh = env.renderers[1];
  assert.deepEqual(fresh.got, [
    { t: "release", version: 7, channel: "release", signer: SIG },
    { t: "screen", screen: "pair" },
    { t: "notice", notice: "unlinked" },
  ]);
  // Only once: a later pair screen has no notice.
  w.emit({ t: "state", state: "pair" });
  assert.equal(env.renderers.at(-1).got.filter((u) => u.t === "notice").length, 1);
});

test("send_to_a_group_is_dropped_in_m1", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "conversations", items: [{ id: "g:abc", kind: "group", title: "Team", lastTs: 1, unread: 0, autoKeep: false }] });
  r.act({ t: "openConversation", id: "g:abc" });
  r.act({ t: "sendText", convId: "g:abc", text: "hi" });
  assert.deepEqual(w.sent, [{ t: "openConversation", convId: "g:abc" }]);
});

test("disconnect_returns_to_pair_screen_and_clears_state_in_the_shell", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  env.renderers[0].act({ t: "openConversation", id: "c" });
  // the vault ends the session while chats are showing
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "pairState", state: "closed", reason: "terminated" });
  assert.ok(env.renderers[0].destroyed, "the renderer that held the chats is discarded");
  const fresh = env.renderers.at(-1);
  assert.deepEqual(fresh.got.slice(1), [
    { t: "screen", screen: "pair" }, { t: "pairState", state: "closed", reason: "terminated" },
  ]);
  // nothing from the old session is addressable any more
  const n = w.sent.length;
  fresh.act({ t: "openConversation", id: "c" });
  fresh.act({ t: "sendText", convId: "c", text: "x" });
  assert.equal(w.sent.length, n);
});

test("channel_signer_and_refusal_reach_the_renderer_and_survive_a_remount", async () => {
  const env = fakeEnv({ integrity: async () => ({ version: 0, channel: "ci-ephemeral", signer: SIG }) });
  await S.startShell(env);
  const [w] = env.workers;
  const rel = { t: "release", version: 0, channel: "ci-ephemeral", signer: SIG };
  assert.deepEqual(env.renderers[0].got[0], rel);
  const why = { kind: "mismatch", channel: "ci-ephemeral", signer: OTHER };
  env.refusedCb(why);
  assert.deepEqual(env.renderers[0].got.at(-1), { t: "buildRefused", ...why });
  // A later renderer (new screen) is told again: the notice does not vanish.
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "conversations", items: [] });
  w.emit({ t: "unlinked" });
  w.emit({ t: "state", state: "pair" });
  const last = env.renderers.at(-1);
  assert.deepEqual(last.got.slice(0, 2), [rel, { t: "buildRefused", ...why }]);
});

test("a_plain_install_failure_reaches_the_renderer_as_failed_not_as_a_mismatch", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  env.refusedCb({ kind: "failed" });
  assert.deepEqual(env.renderers[0].got.at(-1), { t: "buildRefused", kind: "failed" });
});

test("a_refusal_recorded_before_this_page_loaded_is_shown_on_the_first_mount", async () => {
  const why = { kind: "mismatch", channel: "release", signer: OTHER };
  const env = fakeEnv({ integrity: async () => ({ version: 7, channel: "release", signer: SIG, refused: why }) });
  await S.startShell(env);
  assert.deepEqual(env.renderers[0].got.slice(0, 2), [{ t: "release", version: 7, channel: "release", signer: SIG }, { t: "buildRefused", ...why }]);
});

const tick = () => new Promise((r) => setTimeout(r, 0));
const att = (index, fileName) => ({ index, contentType: "image/png", fileName, size: 3, width: 1, height: 1, blurHash: null, caption: null, kept: false });
const msgWith = (id, convId, ...atts) => ({ id, convId, sender: "a", ts: 1, body: "", outgoing: false, status: "received", attachments: atts });

/** Chats screen with conversations c and d known, c open, message m1 (two attachments) shown. */
async function chatWithAttachments(...names) {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c", "d"));
  r.act({ t: "openConversation", id: "c" });
  const atts = (names.length ? names : ["photo.png", null]).map((n, i) => att(i, n));
  w.emit({ t: "messages", convId: "c", items: [msgWith("m1", "c", ...atts)], append: false });
  w.sent.length = 0;
  return { env, w, r };
}

const bytesEvent = (purpose, over = {}) =>
  ({ t: "attachment", msgId: "m1", index: 0, contentType: "image/png", bytes: Uint8Array.from([1, 2, 3]).buffer, purpose, ...over });

test("shell save sanitizes file name and revokes the URL", async () => {
  const cases = [
    ["photo.png", "photo.png"],
    // Right-to-left override (Task 6 review): shown as "invoiceexe.jpg", really an .exe.
    ["invoice\u202Egpj.exe", "invoicegpj.exe"],
    ["../../etc/passwd", "....etcpasswd"],
    ["C:\\Windows\\evil.bat", "CWindowsevil.bat"],
    ['a*b?c"d<e>f|g.txt', "abcdefg.txt"],
    ["a\u0000b\u0007c\u001Fd\u007Fe\u0085f\u009Fg.txt", "abcdefg.txt"],
    ["\u061Cx\u200Ey\u200Fz\u202A\u202B\u202C\u202D\u2066\u2067\u2068\u2069.pdf", "xyz.pdf"],
    ["  spaced.txt \n", "spaced.txt"],
    ["\u202E", "attachment"],
    ["/", "attachment"],
    ["   ", "attachment"],
    [null, "attachment"],
    ["x".repeat(300) + ".jpeg", "x".repeat(115) + ".jpeg"],
    ["y".repeat(300), "y".repeat(120)],
    ["z".repeat(300) + ".not-alnum!", ("z".repeat(300) + ".not-alnum!").slice(0, 120)],
  ];
  for (const [raw, want] of cases) {
    assert.equal(S.saveFileName(raw), want, JSON.stringify(raw));
  }
  assert.equal(S.saveFileName("😀".repeat(200)).length, 240, "never cuts a surrogate pair");
  assert.ok(Array.from(S.saveFileName("a" + "😀".repeat(200))).every((c) => c.length === 2 || c === "a"));

  // End to end: the RTL name is sanitized, the bytes are saved by the shell, the URL revoked.
  const { env, w, r } = await chatWithAttachments("invoice\u202Egpj.exe");
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  assert.deepEqual(w.sent, [{ t: "openAttachment", msgId: "m1", index: 0, purpose: "save" }]);
  w.emit(bytesEvent("save"));
  assert.equal(env.blobs.length, 1);
  assert.deepEqual([...new Uint8Array(await env.blobs[0].arrayBuffer())], [1, 2, 3]);
  assert.deepEqual(env.clicks, [{ href: "blob:shell/1", download: "invoicegpj.exe", attached: false, revokedBefore: 0 }],
    "a detached anchor, clicked before the URL is revoked");
  await tick();
  assert.deepEqual(env.revoked, ["blob:shell/1"]);
  assert.equal(env.doc.querySelector("a"), null, "nothing left in the page");
  // An unrequested save (or a repeat) does nothing.
  w.emit(bytesEvent("save"));
  w.emit(bytesEvent("save", { index: 1 }));
  assert.equal(env.clicks.length, 1);
});

test("attachment for a save never reaches the renderer", async () => {
  const { env, w, r } = await chatWithAttachments();
  r.act({ t: "saveAttachment", msgId: "m1", index: 1 });
  const n = r.got.length;
  w.emit(bytesEvent("save", { index: 1 }));
  assert.equal(r.got.length, n, "no update at all for the save");
  assert.ok(!r.got.some((u) => u.t === "attachment"));
  assert.equal(env.clicks.length, 1);
  assert.equal(env.clicks[0].download, "attachment", "no file name: the fallback");
  // Save bytes the shell did not ask for are not displayed either.
  w.emit(bytesEvent("save"));
  assert.equal(r.got.length, n);
  // Errors carry no bytes and reach the renderer.
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  w.emit({ t: "attachmentError", msgId: "m1", index: 0, code: "gone" });
  assert.deepEqual(r.got.at(-1), { t: "attachmentError", msgId: "m1", index: 0, code: "gone" });
  w.emit(bytesEvent("save"));
  assert.equal(env.clicks.length, 1, "the failed save is no longer pending");
});

test("attachment_bytes_for_display_reach_only_the_open_conversation", async () => {
  const { env, w, r } = await chatWithAttachments();
  r.act({ t: "openAttachment", msgId: "m1", index: 0 });
  assert.deepEqual(w.sent, [{ t: "openAttachment", msgId: "m1", index: 0, purpose: "view" }]);
  const e = bytesEvent("view");
  const buf = e.bytes;
  w.emit(e);
  const u = r.got.at(-1);
  assert.deepEqual(Object.keys(u).sort(), ["bytes", "contentType", "index", "msgId", "t"], "the purpose stays in the shell");
  assert.equal(u.bytes, buf, "the same buffer, moved on");
  assert.deepEqual(r.transfers.at(-1), [buf], "transferred to the renderer");
  assert.equal(env.blobs.length, 0, "nothing saved");

  // Another conversation opened: bytes for the old one are dropped.
  r.act({ t: "openConversation", id: "d" });
  const n = r.got.length;
  w.emit(bytesEvent("view"));
  // Unknown messages, too.
  w.emit(bytesEvent("view", { msgId: "zz" }));
  assert.equal(r.got.length, n);
  // A message announced for a conversation that is not open is not addressable.
  w.emit({ t: "messages", convId: "c", items: [msgWith("m2", "c", att(0, "x"))], append: true });
  w.sent.length = 0;
  r.act({ t: "openAttachment", msgId: "m2", index: 0 });
  assert.deepEqual(w.sent, []);
});

test("attachment_actions_are_checked_by_the_shell", async () => {
  const { env, w, r } = await chatWithAttachments();
  // Unknown message, index past the message's attachments, invalid shapes: dropped.
  for (const a of [
    { t: "openAttachment", msgId: "nope", index: 0 }, { t: "keepAttachment", msgId: "m1", index: 2 },
    { t: "unkeepAttachment", msgId: "m1", index: 31 }, { t: "saveAttachment", msgId: "m1", index: 5 },
    { t: "openAttachment", msgId: "m1", index: 99 }, { t: "openAttachment", msgId: "m1", index: 0, purpose: "save" },
    { t: "setAutoKeep", convId: "attacker", on: true }, { t: "setAutoKeep", convId: "c", on: "yes" },
  ]) {
    r.act(a);
  }
  assert.deepEqual(w.sent, [{ t: "openAttachment", msgId: "m1", index: 0, purpose: "view" }],
    "a purpose from the renderer is ignored: an open is always for display");
  w.sent.length = 0;
  r.act({ t: "keepAttachment", msgId: "m1", index: 1 });
  r.act({ t: "unkeepAttachment", msgId: "m1", index: 0 });
  r.act({ t: "setAutoKeep", convId: "c", on: true });
  r.act({ t: "setAutoKeep", convId: "d", on: false });
  assert.deepEqual(w.sent, [
    { t: "keepAttachment", msgId: "m1", index: 1 }, { t: "unkeepAttachment", msgId: "m1", index: 0 },
    { t: "setAutoKeep", convId: "c", on: true }, { t: "setAutoKeep", convId: "d", on: false },
  ]);
  w.emit({ t: "keepCapReached" });
  assert.deepEqual(r.got.at(-1), { t: "keepCapReached" });
  // After a lock nothing is addressable, and pending saves are forgotten.
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  w.emit(bytesEvent("save"));
  assert.equal(env.clicks.length, 0, "a save requested before the lock is not completed after it");
  const fresh = env.renderers.at(-1);
  assert.notEqual(fresh, r);
  w.sent.length = 0;
  fresh.act({ t: "openAttachment", msgId: "m1", index: 0 });
  fresh.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  assert.deepEqual(w.sent, []);
});
