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


/** A fake LayoutEnv: `set(list)` makes exactly those queries match and fires onChange. */
function fakeLayout(on = []) {
  const l = {
    on, fns: [],
    matches: (q) => l.on.includes(q),
    onChange: (fn) => { l.fns.push(fn); return () => { l.fns = l.fns.filter((x) => x !== fn); }; },
    set(list) { l.on = list; for (const fn of l.fns) fn(); },
  };
  return l;
}

/**
 * A fake HistoryEnv (as in nav.test.mjs): states and an index; go() and a user back are
 * traversals applied on flush(), each firing onPop with a clone of the state landed on.
 */
function fakeHistory() {
  const h = {
    states: [null], index: 0, gos: [], pushes: [], replaces: [], queued: [], fn: null, left: 0,
    state: () => h.states[h.index],
    push(s) { h.states.splice(h.index + 1); h.states.push(s); h.index++; h.pushes.push(s); },
    replace(s) { h.states[h.index] = s; h.replaces.push(s); },
    go(d) { h.gos.push(d); h.queued.push(d); },
    onPop(fn) { h.fn = fn; },
    userBack() { h.queued.push(-1); },
    flush() {
      while (h.queued.length) {
        const d = h.queued.shift();
        const i = h.index + d;
        if (i < 0) { h.left++; continue; }
        if (i >= h.states.length) continue;
        h.index = i;
        h.fn?.(structuredClone(h.states[i]));
      }
    },
    navs: () => h.states.slice(0, h.index + 1).map((x) => x?.nav),
  };
  return h;
}

function fakeEnv({ lock = true, integrity = async () => ({ version: 7, channel: "release", signer: SIG }), notify, layout, history, voice, resetInstall } = {}) {
  const { document } = installDom();
  const env = {
    ...(notify ? { notify } : {}),
    ...(resetInstall ? { resetInstall } : {}),
    ...(voice ? { voice } : {}),
    ...(layout ? { layout } : {}),
    ...(history ? { history } : {}),
    doc: document,
    deviceName: "signal-web (Test)",
    clock: 0,
    now: () => env.clock,
    workers: [], renderers: [], opened: [], lostCb: null, alertCb: null,
    acquireLock: async (onLost) => { env.lostCb = onLost; return lock; },
    checkIntegrity: async (onAlert, onRefused) => { env.alertCb = onAlert; env.refusedCb = onRefused; return integrity(); },
    spawnWorker(onEvent, onFail) {
      // Opens carry the shell's request number (`seq`): kept apart in `seqs` (per key, in
      // order) so `sent` reads as before; an answer emitted without one gets the oldest
      // unanswered request of its key, as the worker answers them in order.
      const seqKey = (x) => `${x.msgId}/${x.index}`;
      const withSeq = (e) => {
        if (!e || typeof e !== "object" || (e.t !== "attachment" && e.t !== "attachmentError") || !("purpose" in e) || "seq" in e) return e;
        const q = w.seqs.get(seqKey(e));
        return q && q.length > 0 ? { ...e, seq: q.shift() } : e;
      };
      const w = { sent: [], seqs: new Map(), transfers: [], terminated: false, emit: (e) => onEvent(withSeq(e)), fail: () => onFail(),
        post: (c, transfer) => {
          if (c && c.t === "openAttachment" && "seq" in c) {
            const { seq, ...rest } = c;
            if (!w.seqs.has(seqKey(c))) w.seqs.set(seqKey(c), []);
            w.seqs.get(seqKey(c)).push(seq);
            w.sent.push(rest);
          } else w.sent.push(c);
          w.transfers.push(transfer);
        },
        terminate: () => { w.terminated = true; } };
      env.workers.push(w);
      return w;
    },
    mountRenderer(onAction) {
      const r = {
        got: [], transfers: [], destroyed: false, act: (a) => onAction(a),
        post: (u, transfer) => { r.got.push(u); r.transfers.push(transfer); },
        destroy: () => { r.destroyed = true; },
        hidden: false, hide: () => { r.hidden = true; },
        inert: false, setInert: (on) => { r.inert = on; },
      };
      env.renderers.push(r);
      return r;
    },
    openWindow: (u) => env.opened.push(u),
    installerOpened: 0,
    openInstaller: () => { env.installerOpened++; },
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
/** The layout every renderer is told first when ShellEnv.layout is absent. */
const DESKTOP = Object.freeze({ t: "layout", mode: "desktop", touch: false });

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
  assert.deepEqual(r.got.slice(0, 2), [DESKTOP, { t: "release", version: 7, channel: "release", signer: SIG }]);
  w.emit({ t: "state", state: "pair" });
  assert.deepEqual(screens(r), ["pair"]);
  env.alertCb({ type: "integrity-alert" });
  assert.equal(h.screen, "integrityAlert");
  assert.deepEqual(w.sent.at(-1), { t: "lock" });
  await sleep(0); // destroyed a task after its "wipe"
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
  await sleep(0); // destroyed a task after its "wipe"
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
  assert.deepEqual(r.got.slice(2).filter((u) => u.t !== "theme").map((u) => u.t === "screen" ? "screen:" + u.screen : u.t === "pairState" ? "pairState:" + u.state : u.t), [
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
  assert.deepEqual(w.sent.at(-1), { t: "startLinking", deviceName: "signal-web (Test)", withHistory: true, historyDays: 45 });
  // The window choice passes through; absent means the 45-day default, null (everything) stays null.
  for (const historyDays of [7, 365, null]) {
    r.act({ t: "startLinking", withHistory: true, historyDays });
    assert.deepEqual(w.sent.at(-1), { t: "startLinking", deviceName: "signal-web (Test)", withHistory: true, historyDays });
  }
  // A bad value drops the whole action: nothing is sent (not passed, defaulted or coerced).
  for (const historyDays of [46, "45", 45.5, 0, false]) {
    const n = w.sent.length;
    r.act({ t: "startLinking", withHistory: true, historyDays });
    assert.equal(w.sent.length, n, String(historyDays));
  }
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
  // A valid one passes once a screen shows (before one, session data never does: round 4).
  w.emit({ t: "state", state: "chats" });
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
  await sleep(0); // destroyed a task after its "wipe"
  assert.ok(first.destroyed, "renderer that showed messages is discarded before the pair screen");
  const second = env.renderers[1];
  assert.deepEqual(screens(second), ["pair"]);
  assert.deepEqual(second.got.slice(0, 2), [DESKTOP, { t: "release", version: 7, channel: "release", signer: SIG }]);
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
  assert.ok(env.doc.querySelector("[role=dialog]") === null);

  r.act({ t: "openLink", url: "https://example.org/" });
  env.doc.querySelector("[role=dialog] button.cancel").dispatchEvent(new env.doc.defaultView.Event("click"));
  assert.equal(env.opened.length, 1);
  assert.ok(env.doc.querySelector("[role=dialog]") === null);
});

test("non_http_links_are_refused", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  env.workers[0].emit({ t: "state", state: "chats" });
  for (const url of ["javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "blob:https://x/1", "not a url"]) {
    env.renderers[0].act({ t: "openLink", url });
    assert.ok(env.doc.querySelector("[role=dialog] button.open") === null, url);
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

test("the_send_budget_tolerates_a_clock_jumping_back", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  r.act({ t: "openConversation", id: "c" });
  const sends = () => w.sent.filter((c) => c.t === "sendText").length;
  const flood = () => { for (let i = 0; i < 20; i++) r.act({ t: "sendText", convId: "c", text: "m" + i }); };
  r.act({ t: "sendText", convId: "c", text: "before" });
  env.clock -= 3_600_000; // the clock was set back an hour
  r.act({ t: "sendText", convId: "c", text: "after" });
  assert.equal(sends(), 2, "still within the burst");
  flood();
  assert.equal(sends(), S.SEND_BURST, "and no more than the burst");
  env.clock += 1000;
  flood();
  assert.equal(sends(), S.SEND_BURST + S.SEND_RATE_PER_S, "refills from the new time");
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
  await sleep(0); // destroyed a task after its "wipe"
  assert.ok(env.renderers[0].destroyed);
  const fresh = env.renderers[1];
  assert.deepEqual(fresh.got, [
    DESKTOP,
    { t: "release", version: 7, channel: "release", signer: SIG },
    { t: "theme", mode: "dark" },
    { t: "screen", screen: "pair" },
    { t: "notice", notice: "unlinked" },
  ]);
  // Only once: a later pair screen has no notice.
  w.emit({ t: "state", state: "pair" });
  assert.equal(env.renderers.at(-1).got.filter((u) => u.t === "notice").length, 1);
});

test("unlink_wipes_the_old_renderer_so_its_audio_and_urls_go", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  const [r] = env.renderers;
  w.emit({ t: "unlinked" });
  w.emit({ t: "state", state: "pair" });
  // The renderer's "wipe" runs revokeAll (render.test wipe_stops_audio_and_revokes_the_url).
  assert.deepEqual(r.got.at(-1), { t: "wipe" });
  assert.equal(r.destroyed, false, "the wipe runs before the destroy");
  await sleep(0);
  assert.equal(r.destroyed, true);
});

const group = (sendState) => ({ id: "g:abc", kind: "group", title: "Team", lastTs: 1, unread: 0, autoKeep: false, sendState });

test("send_to_a_group_is_forwarded_only_when_its_state_is_ok", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "conversations", items: [group("loading")] });
  r.act({ t: "openConversation", id: "g:abc" });
  for (const s of ["loading", "unavailable", "not-member", "admins-only", "pending", "ended"]) {
    w.emit({ t: "conversations", items: [group(s)] });
    r.act({ t: "sendText", convId: "g:abc", text: "hi" });
  }
  assert.deepEqual(w.sent, [{ t: "openConversation", convId: "g:abc" }]);
  w.emit({ t: "conversations", items: [group("ok")] });
  r.act({ t: "sendText", convId: "g:abc", text: "hi" });
  assert.deepEqual(w.sent.at(-1), { t: "sendText", convId: "g:abc", text: "hi" });
  // A group without a sendState is malformed: dropped by the parser, never "ok".
  w.emit({ t: "conversations", items: [{ ...group("ok"), sendState: undefined }] });
  w.emit({ t: "conversations", items: [group("pending")] });
  r.act({ t: "sendText", convId: "g:abc", text: "again" });
  assert.equal(w.sent.filter((c) => c.t === "sendText").length, 1);
});

test("an_unavailable_group_may_be_refreshed_once_more_per_report", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "conversations", items: [group("loading")] });
  r.act({ t: "openConversation", id: "g:abc" });
  r.act({ t: "refreshGroup", convId: "g:abc" });
  r.act({ t: "refreshGroup", convId: "g:abc" });
  const refreshes = () => w.sent.filter((c) => c.t === "refreshGroup").length;
  assert.equal(refreshes(), 1);
  // The refresh failed: one Retry.
  w.emit({ t: "conversations", items: [group("unavailable")] });
  r.act({ t: "refreshGroup", convId: "g:abc" });
  r.act({ t: "refreshGroup", convId: "g:abc" });
  assert.equal(refreshes(), 2);
  // The same report again does not re-arm it; a new failure (after "loading") does.
  w.emit({ t: "conversations", items: [group("unavailable")] });
  r.act({ t: "refreshGroup", convId: "g:abc" });
  assert.equal(refreshes(), 2);
  w.emit({ t: "conversations", items: [group("loading")] });
  w.emit({ t: "conversations", items: [group("unavailable")] });
  r.act({ t: "refreshGroup", convId: "g:abc" });
  assert.equal(refreshes(), 3);
});

test("retry_group_send_only_for_shown_messages_one_at_a_time", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "conversations", items: [group("ok"), { id: "c", kind: "direct", title: "Lena", lastTs: 2, unread: 0, autoKeep: false }] });
  const m = { id: "me.5", convId: "g:abc", sender: "me", ts: 5, body: "hi", outgoing: true, status: "sent", attachments: [],
    notDelivered: 1, notDeliveredNames: ["Unknown member"] };
  r.act({ t: "openConversation", id: "g:abc" });
  w.emit({ t: "messages", convId: "g:abc", append: false, items: [m] });
  w.sent.length = 0;
  // Unknown message, other conversation, malformed: dropped.
  r.act({ t: "retryGroupSend", convId: "g:abc", messageId: "nope.1" });
  r.act({ t: "retryGroupSend", convId: "c", messageId: "me.5" });
  r.act({ t: "retryGroupSend", convId: "g:abc", messageId: "me.5", extra: 1 });
  r.act({ t: "retryGroupSend", convId: "g:abc" });
  assert.deepEqual(w.sent, []);
  r.act({ t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
  r.act({ t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
  assert.deepEqual(w.sent, [{ t: "retryGroupSend", convId: "g:abc", messageId: "me.5" }]);
  // Answered: forwarded to the renderer, and a new retry may go.
  w.emit({ t: "retryDone", convId: "g:abc", messageId: "me.5" });
  assert.deepEqual(r.got.at(-1), { t: "retryDone", convId: "g:abc", messageId: "me.5" });
  r.act({ t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
  assert.equal(w.sent.length, 2);
  // Not a direct chat's message.
  r.act({ t: "openConversation", id: "c" });
  const { notDelivered: _n, notDeliveredNames: _names, ...plain } = m;
  w.emit({ t: "messages", convId: "c", append: false, items: [{ ...plain, id: "me.9", convId: "c" }] });
  assert.deepEqual(r.got.at(-1).items.map((x) => x.id), ["me.9"]);
  r.act({ t: "retryGroupSend", convId: "c", messageId: "me.9" });
  assert.equal(w.sent.filter((c) => c.t === "retryGroupSend").length, 2);
});

test("refresh_group_is_forwarded_once_per_open_group", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "conversations", items: [
    { id: "g:abc", kind: "group", title: "Team", lastTs: 1, unread: 0, autoKeep: false, sendState: "loading" },
    { id: "c", kind: "direct", title: "Lena", lastTs: 2, unread: 0, autoKeep: false },
  ] });
  // Not open, unknown, a direct chat, malformed: dropped.
  r.act({ t: "refreshGroup", convId: "g:abc" });
  r.act({ t: "refreshGroup", convId: "g:zzz" });
  r.act({ t: "openConversation", id: "c" });
  r.act({ t: "refreshGroup", convId: "c" });
  r.act({ t: "openConversation", id: "g:abc" });
  r.act({ t: "refreshGroup", convId: "g:abc", extra: 1 });
  r.act({ t: "refreshGroup", convId: "g:abc" });
  // Once per open: a repeat is dropped until the group is opened again.
  r.act({ t: "refreshGroup", convId: "g:abc" });
  assert.deepEqual(w.sent, [
    { t: "openConversation", convId: "c" }, { t: "openConversation", convId: "g:abc" },
    { t: "refreshGroup", convId: "g:abc" },
  ]);
  w.sent.length = 0;
  r.act({ t: "openConversation", id: "g:abc" });
  r.act({ t: "refreshGroup", convId: "g:abc" });
  assert.deepEqual(w.sent, [{ t: "openConversation", convId: "g:abc" }, { t: "refreshGroup", convId: "g:abc" }]);
  // Not after a lock.
  w.sent.length = 0;
  w.emit({ t: "state", state: "pair" });
  env.renderers.at(-1).act({ t: "refreshGroup", convId: "g:abc" });
  assert.deepEqual(w.sent, []);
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
  await sleep(0); // destroyed a task after its "wipe"
  assert.ok(env.renderers[0].destroyed, "the renderer that held the chats is discarded");
  const fresh = env.renderers.at(-1);
  assert.deepEqual(fresh.got.slice(3), [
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
  assert.deepEqual(env.renderers[0].got.slice(0, 2), [DESKTOP, rel]);
  const why = { kind: "mismatch", channel: "ci-ephemeral", signer: OTHER };
  env.refusedCb(why);
  assert.deepEqual(env.renderers[0].got.at(-1), { t: "buildRefused", ...why });
  // A later renderer (new screen) is told again: the notice does not vanish.
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "conversations", items: [] });
  w.emit({ t: "unlinked" });
  w.emit({ t: "state", state: "pair" });
  const last = env.renderers.at(-1);
  assert.deepEqual(last.got.slice(0, 3), [DESKTOP, rel, { t: "buildRefused", ...why }]);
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
  assert.deepEqual(env.renderers[0].got.slice(0, 3), [DESKTOP, { t: "release", version: 7, channel: "release", signer: SIG }, { t: "buildRefused", ...why }]);
});

// ---- Load new build --------------------------------------------------------------------

const CI_MISMATCH = Object.freeze({ kind: "mismatch", channel: "ci-ephemeral", signer: OTHER });

/** A CI install whose update was refused for another signer: the shell offers "Load new build". */
async function ciMismatch(opts = {}) {
  const resets = [];
  const env = fakeEnv({
    integrity: opts.integrity ?? (async () => ({ version: 0, channel: "ci-ephemeral", signer: SIG, refused: CI_MISMATCH })),
    ...(opts.noReset ? {} : {
      resetInstall: (proceed) => {
        resets.push(1);
        env.proceed = proceed;
        return opts.reset ? opts.reset(env, proceed) : Promise.resolve(opts.ok ?? true);
      },
    }),
  });
  env.resets = resets;
  if (opts.noInstaller) delete env.openInstaller;
  const h = await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  return { env, w, r, h };
}
const newBuildDialog = (env) => env.doc.querySelector("[role=dialog][aria-labelledby=newbuild-title]");
const flush = async () => { for (let i = 0; i < 10; i++) await Promise.resolve(); await sleep(0); };
/** Opens the dialog, waits out the click-through delay and confirms. */
async function confirmNewBuild(env, r) {
  r.act({ t: "loadNewBuild" });
  const dlg = newBuildDialog(env);
  assert.ok(dlg, "dialog open");
  await sleep(S.LINK_OPEN_DELAY_MS + 50);
  click(env, dlg.querySelector("button.danger"));
}

test("load_new_build_asks_in_a_shell_dialog_with_the_spec_text", async () => {
  const { env, w, r } = await ciMismatch();
  w.emit({ t: "state", state: "chats" });
  const focused = [];
  const proto = env.doc.defaultView.HTMLElement.prototype;
  const orig = proto.focus;
  proto.focus = function () { focused.push(this); return orig?.call(this); };
  try {
    r.act({ t: "loadNewBuild" });
  } finally {
    proto.focus = orig;
  }
  const dlg = newBuildDialog(env);
  assert.ok(dlg, "the shell's dialog");
  assert.equal(dlg.getAttribute("aria-modal"), "true");
  assert.equal(r.inert, true, "the renderer is inert under it");
  assert.equal(dlg.querySelector("h2").id, "newbuild-title");
  assert.equal(dlg.querySelector("h2").textContent, "Load the build this server offers now?");
  assert.equal(dlg.querySelector("p").textContent, "signal-web resets on this device and you pair with your vault again.");
  const ok = dlg.querySelector("button.danger");
  const cancel = dlg.querySelector("button.cancel");
  assert.equal(ok.textContent, "Load new build");
  assert.equal(cancel.textContent, "Cancel");
  assert.equal(ok.disabled, true, "disabled at once (no click-through)");
  assert.ok(focused.length > 0 && focused.at(-1) === cancel, "focus starts on Cancel");
  click(env, ok);
  assert.equal(env.resets.length, 0, "a click while disabled does nothing");
  assert.ok(!w.sent.some((c) => c.t === "lock"));
  assert.ok(newBuildDialog(env) === dlg, "still open");
  await sleep(S.LINK_OPEN_DELAY_MS + 50);
  assert.equal(ok.disabled, false);
});

test("load_new_build_confirm_ends_the_session_then_resets_then_opens_the_installer", async () => {
  const { env, w, r, h } = await ciMismatch();
  w.emit({ t: "state", state: "chats" });
  await confirmNewBuild(env, r);
  assert.ok(newBuildDialog(env) === null, "the dialog closed");
  assert.deepEqual(w.sent.at(-1), { t: "lock" });
  assert.equal(env.resets.length, 0, "no reset before the worker is gone");
  assert.equal(env.installerOpened, 0);
  assert.match(env.doc.body.textContent, /Loading the new build/);
  assert.match(env.doc.body.textContent, /signal-web is resetting on this device\. The installer opens next; then pair with your vault again\./);
  assert.equal(env.doc.querySelector(".shell-card").classList.contains("warn"), true);
  assert.equal(h.screen, "newBuild");
  await sleep(0);
  assert.ok(r.destroyed, "the session's renderer is gone");
  w.emit({ t: "state", state: "pair" }); // lock acknowledged
  await flush();
  assert.ok(w.terminated);
  assert.equal(env.resets.length, 1);
  assert.equal(env.installerOpened, 1);
  assert.equal(h.screen, "newBuild");
});

test("load_new_build_cancel_and_escape_change_nothing", async () => {
  const { env, w, r, h } = await ciMismatch();
  w.emit({ t: "state", state: "chats" });
  for (const how of ["cancel", "escape"]) {
    r.act({ t: "loadNewBuild" });
    const dlg = newBuildDialog(env);
    assert.ok(dlg, how);
    const ok = dlg.querySelector("button.danger");
    if (how === "cancel") click(env, dlg.querySelector("button.cancel"));
    else {
      const ev = new env.doc.defaultView.Event("keydown");
      ev.key = "Escape";
      env.doc.querySelector(".overlay").dispatchEvent(ev);
    }
    assert.ok(newBuildDialog(env) === null, how);
    assert.equal(r.inert, false, how);
    await sleep(S.LINK_OPEN_DELAY_MS + 50);
    click(env, ok); // a stale button of the closed dialog
    await flush();
    assert.equal(env.resets.length, 0, how);
    assert.equal(env.installerOpened, 0, how);
    assert.ok(!w.sent.some((c) => c.t === "lock"), how);
    assert.equal(h.screen, "chats", how);
  }
});

test("load_new_build_is_ignored_unless_ci_and_mismatch", async () => {
  const cases = {
    "a release install with a mismatch": { integrity: async () => ({ version: 7, channel: "release", signer: SIG, refused: { kind: "mismatch", channel: "release", signer: OTHER } }) },
    "a CI install without a refusal": { integrity: async () => ({ version: 0, channel: "ci-ephemeral", signer: SIG }) },
    "a mismatch replaced by a failed refusal": { failedAfter: true },
    "a failed refusal only": { integrity: async () => ({ version: 0, channel: "ci-ephemeral", signer: SIG }), failedAfter: true },
    "no resetInstall": { noReset: true },
    "no openInstaller": { noInstaller: true },
  };
  for (const [name, c] of Object.entries(cases)) {
    const { env, w, r, h } = await ciMismatch(c);
    w.emit({ t: "state", state: "chats" });
    if (c.failedAfter) env.refusedCb({ kind: "failed" });
    r.act({ t: "loadNewBuild" });
    assert.ok(env.doc.querySelector("[role=dialog]") === null, name);
    assert.equal(r.inert, false, name);
    await flush();
    assert.equal(env.resets.length, 0, name);
    assert.equal(env.installerOpened ?? 0, 0, name);
    assert.ok(!w.sent.some((c2) => c2.t === "lock"), name);
    assert.equal(h.screen, "chats", name);
  }
  // A second loadNewBuild while the dialog is open: still exactly one dialog.
  {
    const { env, w, r } = await ciMismatch();
    w.emit({ t: "state", state: "chats" });
    r.act({ t: "loadNewBuild" });
    const first = newBuildDialog(env);
    r.act({ t: "loadNewBuild" });
    assert.equal(env.doc.querySelectorAll("[role=dialog]").length, 1);
    assert.ok(newBuildDialog(env) === first);
  }
  // Another shell dialog is open (a link): no second dialog.
  {
    const { env, w, r } = await ciMismatch();
    w.emit({ t: "state", state: "chats" });
    r.act({ t: "openLink", url: "https://example.org/" });
    r.act({ t: "loadNewBuild" });
    assert.equal(env.doc.querySelectorAll("[role=dialog]").length, 1);
    assert.ok(newBuildDialog(env) === null);
  }
  // Extra keys: dropped by the parser.
  {
    const { env, w, r } = await ciMismatch();
    w.emit({ t: "state", state: "chats" });
    r.act({ t: "loadNewBuild", x: 1 });
    assert.ok(env.doc.querySelector("[role=dialog]") === null);
  }
});

test("load_new_build_confirm_rechecks_the_refusal", async () => {
  {
    const { env, w, r, h } = await ciMismatch();
    w.emit({ t: "state", state: "chats" });
    r.act({ t: "loadNewBuild" });
    const dlg = newBuildDialog(env);
    env.refusedCb({ kind: "failed" }); // the refusal changed under the open dialog
    await sleep(S.LINK_OPEN_DELAY_MS + 50);
    click(env, dlg.querySelector("button.danger"));
    assert.ok(newBuildDialog(env) === null, "the confirm only closes the dialog");
    await flush();
    assert.equal(env.resets.length, 0);
    assert.equal(env.installerOpened, 0);
    assert.ok(!w.sent.some((c) => c.t === "lock"));
    assert.equal(h.screen, "chats", "not stopped");
    w.emit({ t: "conversations", items: [] });
    assert.deepEqual(r.got.at(-1), { t: "conversations", items: [] }, "the session goes on");
  }
  {
    const { env, w, r } = await ciMismatch();
    w.emit({ t: "state", state: "chats" });
    r.act({ t: "loadNewBuild" });
    const ok = newBuildDialog(env).querySelector("button.danger");
    await sleep(S.LINK_OPEN_DELAY_MS + 50);
    click(env, ok);
    click(env, ok); // a double click
    w.emit({ t: "state", state: "pair" });
    await flush();
    click(env, ok);
    await flush();
    assert.equal(env.resets.length, 1);
    assert.equal(env.installerOpened, 1);
    assert.equal(w.sent.filter((c) => c.t === "lock").length, 1);
  }
});

test("load_new_build_dialog_closes_on_lost_lock_and_does_nothing", async () => {
  for (const how of ["lostLock", "alert"]) {
    const { env, w, r, h } = await ciMismatch();
    w.emit({ t: "state", state: "chats" });
    r.act({ t: "loadNewBuild" });
    const ok = newBuildDialog(env).querySelector("button.danger");
    if (how === "lostLock") env.lostCb();
    else env.alertCb();
    assert.ok(newBuildDialog(env) === null, how);
    assert.equal(h.screen, how === "lostLock" ? "otherTab" : "integrityAlert");
    await sleep(S.LINK_OPEN_DELAY_MS + 50);
    click(env, ok); // the stale confirm
    r.act({ t: "loadNewBuild" });
    w.emit({ t: "state", state: "pair" });
    await flush();
    assert.ok(env.doc.querySelector("[role=dialog]") === null, how);
    assert.equal(env.resets.length, 0, how);
    assert.equal(env.installerOpened, 0, how);
    assert.equal(h.screen, how === "lostLock" ? "otherTab" : "integrityAlert");
  }
});

test("load_new_build_failure_shows_the_failed_screen_and_stays", async () => {
  for (const how of ["false", "rejects"]) {
    const { env, w, r, h } = await ciMismatch(how === "false" ? { ok: false } : { reset: () => Promise.reject(new Error("boom")) });
    w.emit({ t: "state", state: "chats" });
    await confirmNewBuild(env, r);
    w.emit({ t: "state", state: "pair" });
    await flush();
    assert.equal(env.resets.length, 1, how);
    assert.match(env.doc.body.textContent, /The new build could not be loaded/, how);
    assert.match(env.doc.body.textContent, /This install could not be removed\. Clear this site's data in your browser's settings, then reload this page\./, how);
    assert.ok(!/Loading the new build/.test(env.doc.body.textContent), how);
    assert.equal(env.doc.querySelector(".shell-card").classList.contains("danger"), true, how);
    assert.equal(env.installerOpened, 0, how);
    assert.equal(h.screen, "newBuildFailed", how);
    // It stays: a later state, action or lost lock changes nothing.
    w.emit({ t: "state", state: "chats" });
    env.lostCb();
    assert.equal(h.screen, "newBuildFailed", how);
  }
});

test("an_integrity_alert_during_the_reset_is_not_replaced", async () => {
  const { env, w, r, h } = await ciMismatch({
    reset: (e) => new Promise((res) => setTimeout(() => { e.alertCb(); res(false); }, 5)),
  });
  w.emit({ t: "state", state: "chats" });
  await confirmNewBuild(env, r);
  w.emit({ t: "state", state: "pair" });
  await sleep(20);
  await flush();
  assert.equal(env.resets.length, 1);
  assert.equal(h.screen, "integrityAlert");
  assert.match(env.doc.body.textContent, /could not be verified/);
  assert.ok(!/could not be loaded/.test(env.doc.body.textContent));
  assert.equal(env.installerOpened, 0);
});

test("an_integrity_alert_during_the_grace_keeps_the_install", async () => {
  const { env, w, r, h } = await ciMismatch();
  w.emit({ t: "state", state: "chats" });
  await confirmNewBuild(env, r);
  env.alertCb(); // before the worker confirmed the lock
  w.emit({ t: "state", state: "pair" });
  await flush();
  assert.equal(env.resets.length, 0, "the pinned install stays");
  assert.equal(env.installerOpened, 0);
  assert.equal(h.screen, "integrityAlert");
  assert.match(env.doc.body.textContent, /could not be verified/);
});

test("an_integrity_alert_during_a_reset_that_succeeds_opens_no_installer", async () => {
  const { env, w, r, h } = await ciMismatch({ reset: (e) => { e.alertCb(); return Promise.resolve(true); } });
  w.emit({ t: "state", state: "chats" });
  await confirmNewBuild(env, r);
  w.emit({ t: "state", state: "pair" });
  await flush();
  assert.equal(env.resets.length, 1);
  assert.equal(env.installerOpened, 0, "the alert is not navigated away");
  assert.equal(h.screen, "integrityAlert");
  assert.match(env.doc.body.textContent, /could not be verified/);
});

test("a_lost_lock_during_the_grace_shows_other_tab_and_keeps_the_install", async () => {
  const { env, w, r, h } = await ciMismatch();
  w.emit({ t: "state", state: "chats" });
  await confirmNewBuild(env, r);
  env.lostCb(); // another tab took the connection before the worker confirmed the lock
  w.emit({ t: "state", state: "pair" });
  await flush();
  assert.equal(env.resets.length, 0);
  assert.equal(env.installerOpened, 0);
  assert.equal(h.screen, "otherTab");
  assert.match(env.doc.body.textContent, /open in another tab/);
});

test("the_reset_is_told_to_stop_once_an_integrity_alert_came", async () => {
  const seen = [];
  const { env, w, r, h } = await ciMismatch({
    reset: (e, proceed) => {
      seen.push(proceed()); // before the first unregister: go on
      e.alertCb(); // an alert while the reset is under way
      seen.push(proceed()); // clearInstall checks it again before each unregister
      return Promise.resolve(false);
    },
  });
  w.emit({ t: "state", state: "chats" });
  await confirmNewBuild(env, r);
  w.emit({ t: "state", state: "pair" });
  await flush();
  assert.deepEqual(seen, [true, false]);
  assert.equal(env.installerOpened, 0);
  assert.equal(h.screen, "integrityAlert");
});

test("a_lost_lock_after_the_reset_started_still_completes_and_opens_the_installer", async () => {
  const { env, w, r, h } = await ciMismatch({ reset: (e) => { e.lostCb(); return Promise.resolve(true); } });
  w.emit({ t: "state", state: "chats" });
  await confirmNewBuild(env, r);
  w.emit({ t: "state", state: "pair" });
  await flush();
  assert.equal(env.resets.length, 1);
  assert.equal(env.installerOpened, 1, "a started reset runs to its end");
  assert.equal(h.screen, "newBuild");
});

test("load_new_build_works_from_the_pair_screen_without_a_session", async () => {
  const { env, w, r, h } = await ciMismatch();
  w.emit({ t: "state", state: "pair" });
  await confirmNewBuild(env, r);
  assert.deepEqual(w.sent.at(-1), { t: "lock" });
  assert.equal(h.screen, "newBuild");
  await flush();
  assert.equal(env.resets.length, 0, "stop waits for the locked state (or the grace)");
  w.emit({ t: "state", state: "pair" });
  await flush();
  assert.ok(w.terminated);
  assert.equal(env.resets.length, 1);
  assert.equal(env.installerOpened, 1);
});

test("load_new_build_waits_out_the_lock_grace_for_a_silent_worker", async () => {
  const { env, w, r } = await ciMismatch();
  w.emit({ t: "state", state: "chats" });
  await confirmNewBuild(env, r);
  await sleep(S.LOCK_GRACE_MS - 200);
  assert.equal(env.resets.length, 0);
  assert.ok(!w.terminated);
  await sleep(300);
  await flush();
  assert.ok(w.terminated, "terminated after the grace");
  assert.equal(env.resets.length, 1);
  assert.equal(env.installerOpened, 1);
});

test("shell_posts_the_layout_first_on_mount_and_on_change_only", async () => {
  const N = await import("../build/nav.js");
  // No env.layout: the desktop layout, posted first, and no attribute on the shell's <html>.
  const plain = fakeEnv();
  await S.startShell(plain);
  assert.deepEqual(plain.renderers[0].got[0], { t: "layout", mode: "desktop", touch: false });
  assert.deepEqual(plain.renderers[0].got[1], { t: "release", version: 7, channel: "release", signer: SIG });
  assert.equal(plain.doc.documentElement.hasAttribute("data-layout"), false);

  const layout = fakeLayout([N.PHONE_QUERY, N.COARSE_QUERY]);
  const env = fakeEnv({ layout });
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  assert.deepEqual(r.got[0], { t: "layout", mode: "phone", touch: true });
  assert.deepEqual(r.got[1], { t: "release", version: 7, channel: "release", signer: SIG });
  assert.equal(env.doc.documentElement.dataset.layout, "phone");
  const layouts = (x) => x.got.filter((u) => u.t === "layout");
  // A change of the queries with the same result posts nothing.
  layout.set([N.COARSE_QUERY, N.PHONE_QUERY]);
  assert.equal(layouts(r).length, 1);
  // Rotated to a tablet: one update.
  layout.set([N.TABLET_QUERY, N.COARSE_QUERY]);
  assert.deepEqual(layouts(r), [{ t: "layout", mode: "phone", touch: true }, { t: "layout", mode: "tablet", touch: true }]);
  assert.equal(env.doc.documentElement.dataset.layout, "tablet");
  // A desktop window: the attribute goes.
  layout.set([]);
  assert.deepEqual(layouts(r).at(-1), { t: "layout", mode: "desktop", touch: false });
  assert.equal(env.doc.documentElement.hasAttribute("data-layout"), false);
  assert.equal(layouts(r).length, 3);
  // A new renderer (lock, then the pair screen) is told the layout in effect first.
  layout.set([N.PHONE_QUERY]);
  w.emit({ t: "state", state: "chats" });
  r.act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  const second = env.renderers.at(-1);
  assert.notEqual(second, r);
  assert.deepEqual(second.got[0], { t: "layout", mode: "phone", touch: false });
  assert.equal(layouts(second).length, 1);
  await sleep(0);
  // Only the current renderer hears a change.
  const before = layouts(r).length;
  layout.set([N.TABLET_QUERY, N.COARSE_QUERY]);
  assert.equal(layouts(r).length, before, "a retired renderer is not told");
  assert.deepEqual(layouts(second).at(-1), { t: "layout", mode: "tablet", touch: true });
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const att = (index, fileName) => ({ index, contentType: "image/png", fileName, size: 3, width: 1, height: 1, blurHash: null, caption: null, kept: false });
const msgWith = (id, convId, ...atts) => ({ id, convId, sender: "a", ts: 1, body: "", outgoing: false, status: "received", attachments: atts });

/** Chats screen with conversations c and d known, c open, message m1 shown with one attachment per name. */
async function chatWithAttachments(...names) {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c", "d"));
  r.act({ t: "openConversation", id: "c" });
  const atts = (names.length ? names : ["photo.png", null, "c.bin", "d.bin", "e.bin", "f.bin"]).map((n, i) => att(i, n));
  w.emit({ t: "messages", convId: "c", items: [msgWith("m1", "c", ...atts)], append: false });
  w.sent.length = 0;
  return { env, w, r };
}

const bytesEvent = (purpose, over = {}) =>
  ({ t: "attachment", msgId: "m1", index: 0, contentType: "image/png", bytes: Uint8Array.from([1, 2, 3]).buffer, purpose, ...over });
const saveDialog = (env) => env.doc.querySelector("[role=dialog][aria-labelledby=save-title]");
const click = (env, el) => el.dispatchEvent(new env.doc.defaultView.Event("click"));

test("shell save sanitizes file name and revokes the URL", async (t) => {
  const cases = [
    ["photo.png", "photo.png"],
    // Right-to-left override (Task 6 review): shown as "invoiceexe.jpg", really an .exe.
    ["invoice\u202Egpj.exe", "invoicegpj.exe"],
    ["../../etc/passwd", "etcpasswd"],
    ["C:\\Windows\\evil.bat", "CWindowsevil.bat"],
    ['a*b?c"d<e>f|g.txt', "abcdefg.txt"],
    ["a\u0000b\u0007c\u001Fd\u007Fe\u0085f\u009Fg.txt", "abcdefg.txt"],
    ["\u061Cx\u200Ey\u200Fz\u202A\u202B\u202C\u202D\u2066\u2067\u2068\u2069.pdf", "xyz.pdf"],
    ["  spaced.txt \n", "spaced.txt"],
    ["..", "attachment"],
    [".bashrc", "bashrc"],
    ["x.exe.", "x.exe"],
    [" . x.exe . ", "x.exe"],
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
  // (An .exe is refused outright: renderer_cannot_trigger_save_without_shell_confirm.)
  const { env, w, r } = await chatWithAttachments("invoice\u202Efdp.txt");
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  assert.deepEqual(w.sent, [{ t: "openAttachment", msgId: "m1", index: 0, purpose: "save" }]);
  w.emit(bytesEvent("save"));
  assert.equal(saveDialog(env).querySelector("p.file").textContent, "Save \u201Cinvoicefdp.txt\u201D (3 B)?");
  await sleep(S.LINK_OPEN_DELAY_MS + 50);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  click(env, saveDialog(env).querySelector("button.save"));
  assert.equal(env.blobs.length, 1);
  assert.deepEqual([...new Uint8Array(await env.blobs[0].arrayBuffer())], [1, 2, 3]);
  assert.deepEqual(env.clicks, [{ href: "blob:shell/1", download: "invoicefdp.txt", attached: false, revokedBefore: 0 }],
    "a detached anchor, clicked before the URL is revoked");
  assert.equal(S.SAVE_REVOKE_MS, 1000);
  t.mock.timers.tick(S.SAVE_REVOKE_MS - 1);
  assert.deepEqual(env.revoked, [], "the URL lives on briefly for the download");
  t.mock.timers.tick(1);
  assert.deepEqual(env.revoked, ["blob:shell/1"]);
  assert.ok(env.doc.querySelector("a") === null, "nothing left in the page");
  assert.ok(saveDialog(env) === null);
  // An unrequested save (or a repeat) does nothing.
  w.emit(bytesEvent("save"));
  w.emit(bytesEvent("save", { index: 1 }));
  assert.ok(saveDialog(env) === null);
  assert.equal(env.clicks.length, 1);
});

test("save_url_is_revoked_even_if_the_click_throws", async (t) => {
  const { env, w, r } = await chatWithAttachments();
  const create = env.doc.createElement;
  env.doc.createElement = (n) => {
    const el = create(n);
    if (n === "a") el.click = () => { throw new Error("blocked"); };
    return el;
  };
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  w.emit(bytesEvent("save"));
  await sleep(S.LINK_OPEN_DELAY_MS + 50);
  const save = saveDialog(env).querySelector("button.save");
  t.mock.timers.enable({ apis: ["setTimeout"] });
  // linkedom reports listener errors; call the handler path through dispatch and ignore the throw.
  try { click(env, save); } catch { /* the click's error */ }
  t.mock.timers.tick(S.SAVE_REVOKE_MS);
  assert.deepEqual(env.revoked, ["blob:shell/1"]);
});

test("save requires a shell confirmation click", async () => {
  const { env, w, r } = await chatWithAttachments();
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  w.emit(bytesEvent("save"));
  const dlg = saveDialog(env);
  assert.ok(dlg, "the shell asks first");
  assert.equal(env.blobs.length, 0, "nothing saved before the click");
  assert.equal(env.clicks.length, 0);
  const save = dlg.querySelector("button.save");
  assert.equal(save.disabled, true, "no click-through");
  click(env, save);
  assert.equal(env.clicks.length, 0, "early click ignored");
  await sleep(S.LINK_OPEN_DELAY_MS + 50);
  // The renderer cannot press it: no action of its own saves.
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  r.act({ t: "confirmSas" });
  assert.equal(env.clicks.length, 0);
  click(env, save);
  assert.equal(env.clicks.length, 1);
  assert.equal(env.clicks[0].download, "photo.png");
  assert.ok(saveDialog(env) === null);
  click(env, save); // a second click on the closed dialog
  assert.equal(env.clicks.length, 1);
});

test("cancel discards the bytes", async () => {
  for (const how of ["cancel", "escape", "lock"]) {
    const { env, w, r } = await chatWithAttachments();
    r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
    w.emit(bytesEvent("save"));
    const dlg = saveDialog(env);
    const save = dlg.querySelector("button.save");
    if (how === "cancel") click(env, dlg.querySelector("button.cancel"));
    if (how === "escape") {
      const ev = new env.doc.defaultView.Event("keydown");
      ev.key = "Escape";
      env.doc.querySelector(".overlay").dispatchEvent(ev);
    }
    if (how === "lock") w.emit({ t: "state", state: "pair" });
    assert.ok(saveDialog(env) === null, how);
    await sleep(S.LINK_OPEN_DELAY_MS + 50);
    click(env, save); // a stale button from the closed dialog
    assert.equal(env.blobs.length, 0, how);
    assert.equal(env.clicks.length, 0, how);
    if (how !== "lock") {
      // The same file can be asked for again.
      r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
      assert.deepEqual(w.sent.at(-1), { t: "openAttachment", msgId: "m1", index: 0, purpose: "save" }, how);
    }
  }
});

test("second save request while a dialog is open is dropped", async () => {
  const { env, w, r } = await chatWithAttachments();
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  r.act({ t: "saveAttachment", msgId: "m1", index: 1 }); // first one still in flight
  assert.equal(w.sent.length, 1);
  w.emit(bytesEvent("save"));
  r.act({ t: "saveAttachment", msgId: "m1", index: 1 });
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  assert.equal(w.sent.length, 1, "nothing asked while the dialog is open");
  assert.equal(env.doc.querySelectorAll("[role=dialog]").length, 1);
  // A link dialog cannot replace it either.
  r.act({ t: "openLink", url: "https://example.org/" });
  assert.equal(env.doc.querySelectorAll("[role=dialog]").length, 1);
  assert.ok(saveDialog(env));
  // Save bytes arriving while another dialog is open are dropped, not queued.
  click(env, saveDialog(env).querySelector("button.cancel"));
  r.act({ t: "openLink", url: "https://example.org/" });
  r.act({ t: "saveAttachment", msgId: "m1", index: 1 });
  w.emit(bytesEvent("save", { index: 1 }));
  assert.ok(saveDialog(env) === null);
  assert.equal(env.clicks.length, 0);
});

test("save bytes are wiped once saved, cancelled or dropped", async () => {
  const zeroed = (b) => new Uint8Array(b).every((x) => x === 0);
  // Saved: the Blob keeps its own copy, the shell's buffer is wiped.
  {
    const { env, w, r } = await chatWithAttachments();
    r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
    const e = bytesEvent("save");
    w.emit(e);
    assert.equal(zeroed(e.bytes), false, "kept while the dialog is open");
    await sleep(S.LINK_OPEN_DELAY_MS + 50);
    click(env, saveDialog(env).querySelector("button.save"));
    assert.deepEqual([...new Uint8Array(await env.blobs[0].arrayBuffer())], [1, 2, 3]);
    assert.ok(zeroed(e.bytes), "saved");
  }
  // Cancel, Escape, a lock.
  for (const how of ["cancel", "escape", "lock"]) {
    const { env, w, r } = await chatWithAttachments();
    r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
    const e = bytesEvent("save");
    w.emit(e);
    const dlg = saveDialog(env);
    if (how === "cancel") click(env, dlg.querySelector("button.cancel"));
    if (how === "escape") {
      const ev = new env.doc.defaultView.Event("keydown");
      ev.key = "Escape";
      env.doc.querySelector(".overlay").dispatchEvent(ev);
    }
    if (how === "lock") w.emit({ t: "state", state: "pair" });
    assert.ok(zeroed(e.bytes), how);
  }
  // Dropped: bytes arriving while another dialog is open, or not asked for.
  {
    const { env, w, r } = await chatWithAttachments();
    r.act({ t: "saveAttachment", msgId: "m1", index: 1 });
    r.act({ t: "openLink", url: "https://example.org/" });
    const e = bytesEvent("save", { index: 1 });
    w.emit(e);
    assert.ok(saveDialog(env) === null);
    assert.ok(zeroed(e.bytes), "dropped under another dialog");
    const u = bytesEvent("save", { index: 2 });
    w.emit(u);
    assert.ok(zeroed(u.bytes), "unrequested");
  }
});

test("attachment for a save never reaches the renderer", async () => {
  const { env, w, r } = await chatWithAttachments();
  r.act({ t: "saveAttachment", msgId: "m1", index: 1 });
  const n = r.got.length;
  w.emit(bytesEvent("save", { index: 1 }));
  await sleep(S.LINK_OPEN_DELAY_MS + 50);
  click(env, saveDialog(env).querySelector("button.save"));
  assert.equal(r.got.length, n, "no update at all for the save");
  assert.ok(!r.got.some((u) => u.t === "attachment"));
  assert.equal(env.clicks.length, 1);
  assert.equal(env.clicks[0].download, "attachment", "no file name: the fallback");
  assert.ok(!JSON.stringify(r.got).includes("blob:"), "the URL stays in the shell");
  // Save bytes the shell did not ask for are not displayed either.
  w.emit(bytesEvent("save"));
  assert.equal(r.got.length, n);
  // Errors carry no bytes and reach the renderer.
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  w.emit({ t: "attachmentError", msgId: "m1", index: 0, code: "gone", purpose: "save" });
  assert.deepEqual(r.got.at(-1), { t: "attachmentError", msgId: "m1", index: 0, code: "gone" });
  w.emit(bytesEvent("save"));
  assert.ok(saveDialog(env) === null, "the failed save is no longer pending");
});

test("late_save_after_lock_is_dropped", async () => {
  const { env, w, r } = await chatWithAttachments();
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  r.act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  w.emit(bytesEvent("save"));
  assert.ok(saveDialog(env) === null);
  w.emit({ t: "state", state: "chats" });
  w.emit(bytesEvent("save"));
  assert.ok(saveDialog(env) === null, "a save asked for before the lock never completes");
  assert.equal(env.blobs.length, 0);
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
  assert.ok(saveDialog(env) === null);
  // Bytes nobody asked for (or a repeat) are dropped.
  const n0 = r.got.length;
  w.emit(bytesEvent("view"));
  assert.equal(r.got.length, n0);

  // Another conversation opened: bytes and errors for the old one are dropped.
  r.act({ t: "openAttachment", msgId: "m1", index: 1 });
  r.act({ t: "openAttachment", msgId: "m1", index: 2 });
  r.act({ t: "openConversation", id: "d" });
  const n = r.got.length;
  w.emit(bytesEvent("view", { index: 1 }));
  w.emit({ t: "attachmentError", msgId: "m1", index: 2, code: "network", purpose: "view" });
  w.emit(bytesEvent("view", { msgId: "zz" }));
  assert.equal(r.got.length, n);
  // A message announced for a conversation that is not open is not addressable.
  w.emit({ t: "messages", convId: "c", items: [msgWith("m2", "c", att(0, "x"))], append: true });
  w.sent.length = 0;
  r.act({ t: "openAttachment", msgId: "m2", index: 0 });
  assert.deepEqual(w.sent, []);
});

test("duplicate and excess openAttachment requests are not forwarded", async () => {
  const { env, w, r } = await chatWithAttachments();
  assert.equal(S.MAX_ATTACHMENTS_IN_FLIGHT, 4);
  r.act({ t: "openAttachment", msgId: "m1", index: 0 });
  r.act({ t: "openAttachment", msgId: "m1", index: 0 }); // duplicate in flight
  assert.equal(w.sent.length, 1);
  assert.ok(!r.got.some((u) => u.t === "attachmentError"), "a duplicate is dropped silently");
  r.act({ t: "openAttachment", msgId: "m1", index: 1 });
  r.act({ t: "saveAttachment", msgId: "m1", index: 2 }); // saves count too
  r.act({ t: "openAttachment", msgId: "m1", index: 3 });
  assert.equal(w.sent.length, 4);
  r.act({ t: "openAttachment", msgId: "m1", index: 4 });
  r.act({ t: "openAttachment", msgId: "m1", index: 5 });
  assert.equal(w.sent.length, 4, "the cap holds");
  assert.deepEqual(r.got.slice(-2), [
    { t: "attachmentError", msgId: "m1", index: 4, code: "network" },
    { t: "attachmentError", msgId: "m1", index: 5, code: "network" },
  ], "the renderer may retry");
  // An answer (bytes or error) frees the slot.
  w.emit(bytesEvent("view"));
  r.act({ t: "openAttachment", msgId: "m1", index: 4 });
  assert.deepEqual(w.sent.at(-1), { t: "openAttachment", msgId: "m1", index: 4, purpose: "view" });
  w.emit({ t: "attachmentError", msgId: "m1", index: 1, code: "gone", purpose: "view" });
  r.act({ t: "openAttachment", msgId: "m1", index: 0 });
  assert.equal(w.sent.length, 6);
  r.act({ t: "openAttachment", msgId: "m1", index: 5 });
  assert.equal(w.sent.length, 6);
  // A lock frees every slot.
  r.act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  const fresh = env.renderers.at(-1);
  fresh.act({ t: "openConversation", id: "c" });
  w.emit({ t: "messages", convId: "c", items: [msgWith("m1", "c", ...[0, 1, 2, 3].map((i) => att(i, null)))], append: false });
  w.sent.length = 0;
  for (const index of [0, 1, 2, 3]) fresh.act({ t: "openAttachment", msgId: "m1", index });
  assert.equal(w.sent.length, 4);
});

test("attachment_actions_are_checked_by_the_shell", async () => {
  const { env, w, r } = await chatWithAttachments("photo.png", null);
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
  // After a lock nothing is addressable.
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  const fresh = env.renderers.at(-1);
  assert.notEqual(fresh, r);
  w.sent.length = 0;
  fresh.act({ t: "openAttachment", msgId: "m1", index: 0 });
  fresh.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  assert.deepEqual(w.sent, []);
});

test("the renderer is inert while a shell dialog is open", async () => {
  const { env, w, r } = await chatWithAttachments();
  const esc = () => {
    const ev = new env.doc.defaultView.Event("keydown");
    ev.key = "Escape";
    env.doc.querySelector(".overlay").dispatchEvent(ev);
  };
  // Link dialog: Cancel, Escape, Open.
  for (const close of [() => click(env, env.doc.querySelector("button.cancel")), esc]) {
    r.act({ t: "openLink", url: "https://example.org/" });
    assert.equal(r.inert, true);
    close();
    assert.equal(r.inert, false);
  }
  r.act({ t: "openLink", url: "https://example.org/" });
  assert.equal(r.inert, true);
  await sleep(S.LINK_OPEN_DELAY_MS + 50);
  click(env, env.doc.querySelector("button.open"));
  assert.equal(r.inert, false);
  // Save dialog: Save, Cancel, Escape.
  for (const close of ["save", "cancel", "escape"]) {
    r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
    w.emit(bytesEvent("save"));
    assert.equal(r.inert, true, close);
    if (close === "escape") esc();
    else {
      if (close === "save") await sleep(S.LINK_OPEN_DELAY_MS + 50);
      click(env, saveDialog(env).querySelector("button." + close));
    }
    assert.equal(r.inert, false, close);
    assert.ok(saveDialog(env) === null);
  }
  // A lock closes the dialog with the renderer that showed it; the fresh one is not inert.
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  w.emit(bytesEvent("save"));
  assert.equal(r.inert, true);
  w.emit({ t: "state", state: "pair" });
  await sleep(0); // destroyed a task after its "wipe"
  assert.ok(r.destroyed);
  const fresh = env.renderers.at(-1);
  assert.notEqual(fresh, r);
  assert.equal(fresh.inert, false);
  assert.ok(saveDialog(env) === null);
});

const themeOf = (env) => env.doc.documentElement.getAttribute("data-theme");
const themes = (r) => r.got.filter((u) => u.t === "theme");

test("theme is dark before unlock, including the shell's own screens", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [r] = env.renderers;
  assert.equal(themeOf(env), "dark");
  assert.deepEqual(themes(r), [{ t: "theme", mode: "dark" }], "sent on mount");
  // The system preference is no longer read: the env has no such hook.
  assert.ok(!("systemTheme" in env));
  const other = fakeEnv({ lock: false });
  await S.startShell(other);
  assert.equal(themeOf(other), "dark", "the other-tab card is dark");
});

test("stored light applies once unlocked; the toggle goes through the worker", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "pair" });
  // Before unlock the stored setting cannot apply (nor can a worker claim one).
  w.emit({ t: "themeSetting", setting: "light" });
  assert.equal(themeOf(env), "dark");
  r.act({ t: "setTheme", mode: "light" });
  assert.ok(!w.sent.some((c) => c.t === "setTheme"), "no setting before unlock");

  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "themeSetting", setting: "light" });
  assert.equal(themeOf(env), "light");
  assert.deepEqual(themes(r).at(-1), { t: "theme", mode: "light" });
  const n = themes(r).length;
  w.emit({ t: "themeSetting", setting: "light" });
  assert.equal(themes(r).length, n, "unchanged: nothing new");

  // The toggle: forwarded to the worker, applied once the worker reports it stored.
  r.act({ t: "setTheme", mode: "dark" });
  r.act({ t: "setTheme", mode: "system" }); // no longer a choice: dropped
  r.act({ t: "setTheme", mode: "sepia" }); // invalid: dropped
  assert.deepEqual(w.sent.filter((c) => c.t === "setTheme"), [{ t: "setTheme", mode: "dark" }]);
  assert.equal(themeOf(env), "light");
  w.emit({ t: "themeSetting", setting: "system" }); // invalid from the worker too: dropped
  assert.equal(themeOf(env), "light");
  w.emit({ t: "themeSetting", setting: "dark" });
  assert.equal(themeOf(env), "dark");
  assert.deepEqual(themes(r).at(-1), { t: "theme", mode: "dark" });
});

test("lock returns to dark", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "themeSetting", setting: "light" });
  assert.equal(themeOf(env), "light");
  env.renderers[0].act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  assert.equal(themeOf(env), "dark");
  const fresh = env.renderers.at(-1);
  assert.notEqual(fresh, env.renderers[0]);
  assert.deepEqual(themes(fresh), [{ t: "theme", mode: "dark" }]);
  // A late setting from the closed session is ignored.
  w.emit({ t: "themeSetting", setting: "light" });
  assert.equal(themeOf(env), "dark");

  // The link screen is unlocked too; an integrity stop locks.
  w.emit({ t: "state", state: "link" });
  w.emit({ t: "themeSetting", setting: "light" });
  assert.equal(themeOf(env), "light");
  env.alertCb();
  assert.equal(themeOf(env), "dark", "the alert screen is dark");
});

// ---- reset, history, read, cancel ----

const resetDialog = (env) => env.doc.querySelector("[role=dialog][aria-labelledby=reset-title]");
const typeInto = (env, input, v) => { input.value = v; input.dispatchEvent(new env.doc.defaultView.Event("input")); };

test("reset_asks_in_a_shell_dialog_and_requires_exactly_RESET", async () => {
  const { env, w, r } = await chatWithAttachments("a.png");
  r.act({ t: "resetData" });
  const d = resetDialog(env);
  assert.ok(d, "shell-owned dialog");
  assert.ok(r.inert, "renderer inert while it is open");
  assert.equal(d.querySelector("h2").textContent, "Reset signal-web data");
  assert.equal(d.querySelector("p").textContent,
    "This deletes all signal-web messages, names and kept media from your vault. Old data leaves the vault and its replicas at the vault's next compaction. Afterwards, remove the old “signal-web” entry under Settings › Linked devices on your phone, then link again.");
  assert.equal(d.querySelector("label").textContent, "Type RESET to confirm");
  const input = d.querySelector("input");
  assert.equal(input.value, "", "not prefilled");
  assert.equal(input.getAttribute("autocomplete"), "off");
  assert.equal(input.getAttribute("spellcheck"), "false");
  assert.equal(input.getAttribute("value"), null);
  const btn = d.querySelector("button.danger");
  assert.ok(btn.disabled);
  for (const v of ["reset", "RESET ", " RESET", "RESE", "RESETT", "ＲＥＳＥＴ", "R​ESET"]) {
    typeInto(env, input, v);
    assert.ok(btn.disabled, v);
    btn.disabled = false; // even a forced click does nothing
    click(env, btn);
    assert.equal(w.sent.length, 0, v);
    assert.ok(resetDialog(env), v);
  }
  typeInto(env, input, "RESET");
  assert.ok(!btn.disabled);
  click(env, btn);
  assert.deepEqual(w.sent, [{ t: "resetData", confirm: "RESET" }]);
  assert.equal(resetDialog(env), null);
  assert.ok(!r.inert);
});

test("reset_dialog_cancel_sends_nothing_and_only_opens_on_chats", async () => {
  const { env, w, r } = await chatWithAttachments("a.png");
  r.act({ t: "resetData" });
  click(env, resetDialog(env).querySelector("button.cancel"));
  assert.equal(resetDialog(env), null);
  assert.equal(w.sent.length, 0);
  w.emit({ t: "state", state: "link" });
  r.act({ t: "resetData" });
  assert.equal(resetDialog(env), null, "not on the link screen");
});

test("reset_outcome_becomes_a_notice_on_the_fresh_pair_screen", async () => {
  for (const [ok, notice] of [[true, "reset"], [false, "resetFailed"]]) {
    const env = fakeEnv();
    await S.startShell(env);
    const [w] = env.workers;
    w.emit({ t: "state", state: "chats" });
    w.emit({ t: "reset", ok });
    w.emit({ t: "state", state: "pair" });
    await sleep(0); // destroyed a task after its "wipe"
    assert.ok(env.renderers[0].destroyed, "fresh renderer");
    assert.deepEqual(env.renderers[1].got.filter((u) => u.t === "notice"), [{ t: "notice", notice }]);
    // The vault session closed first: the notice goes to the pair screen at once.
    const env2 = fakeEnv();
    await S.startShell(env2);
    const [w2] = env2.workers;
    w2.emit({ t: "state", state: "chats" });
    w2.emit({ t: "state", state: "pair" });
    w2.emit({ t: "reset", ok });
    assert.deepEqual(env2.renderers.at(-1).got.at(-1), { t: "notice", notice });
  }
});

test("history_read_and_cancel_actions_are_gated", async () => {
  const { env, w, r } = await chatWithAttachments("a.png");
  Object.defineProperty(env.doc, "visibilityState", { value: "visible", configurable: true });
  w.emit({ t: "historyProgress", phase: "waiting", done: 0, total: 3600000, detail: null });
  r.act({ t: "skipHistory" });
  r.act({ t: "stopHistory" });
  r.act({ t: "markRead", convId: "c" });
  r.act({ t: "markRead", convId: "d" }); // known but not open
  r.act({ t: "markRead", convId: "zzz" });
  r.act({ t: "cancelAttachment", msgId: "m1", index: 0 });
  r.act({ t: "cancelAttachment", msgId: "m1", index: 5 }); // not shown
  r.act({ t: "cancelAttachment", msgId: "other", index: 0 });
  r.act({ t: "skipHistory", extra: 1 }); // invalid
  assert.deepEqual(w.sent, [
    { t: "skipHistory" }, { t: "stopHistory" }, { t: "markRead", convId: "c" },
    { t: "cancelAttachment", msgId: "m1", index: 0 },
  ]);
  w.sent.length = 0;
  w.emit({ t: "state", state: "link" });
  r.act({ t: "skipHistory" });
  r.act({ t: "markRead", convId: "c" });
  assert.deepEqual(w.sent, []);
});

test("history_events_and_removed_messages_reach_the_renderer", async () => {
  const { env, w, r } = await chatWithAttachments("a.png");
  const p = { t: "historyProgress", phase: "verifying", done: 0, total: 0, detail: null };
  w.emit(p);
  w.emit({ ...p, extra: "x" }); // dropped
  w.emit({ t: "historyAction", action: "skip", ok: false });
  w.emit({ t: "messageRemoved", convId: "c", messageId: "m1" });
  assert.deepEqual(r.got.slice(-3), [p, { t: "historyAction", action: "skip", ok: false },
    { t: "messageRemoved", convId: "c", messageId: "m1" }]);
  // The removed message is no longer addressable.
  w.sent.length = 0;
  r.act({ t: "openAttachment", msgId: "m1", index: 0 });
  r.act({ t: "cancelAttachment", msgId: "m1", index: 0 });
  assert.deepEqual(w.sent, []);
  void env;
});

test("history_halted_reaches_the_renderer_and_ends_skipping", async () => {
  const { w, r } = await chatWithAttachments("a.png");
  w.emit({ t: "historyProgress", phase: "waiting", done: 0, total: 3_600_000, detail: null });
  w.emit({ t: "historyProgress", phase: "downloading", done: 0, total: 0, detail: null });
  w.emit({ t: "historyAction", action: "skip", ok: false });
  w.emit({ t: "historyHalted" });
  w.emit({ t: "historyHalted", extra: 1 }); // dropped
  assert.deepEqual(r.got.slice(-2), [{ t: "historyAction", action: "skip", ok: false }, { t: "historyHalted" }]);
  // Nothing runs: no skip is forwarded until the worker reports a wait again.
  w.sent.length = 0;
  r.act({ t: "skipHistory" });
  assert.deepEqual(w.sent, []);
});

// ---- fix round 1 ----

const setVisibility = (env, v) => Object.defineProperty(env.doc, "visibilityState", { value: v, configurable: true });

test("skip_is_forwarded_only_while_the_history_waits", async () => {
  const { env, w, r } = await chatWithAttachments("a.png");
  setVisibility(env, "visible");
  r.act({ t: "skipHistory" }); // no history phase known
  const hp = (phase) => ({ t: "historyProgress", phase, done: 0, total: 0, detail: null });
  for (const phase of ["downloading", "verifying", "importing", "done", "failed"]) {
    w.emit(hp(phase));
    r.act({ t: "skipHistory" });
  }
  assert.deepEqual(w.sent, []);
  w.emit(hp("waiting"));
  r.act({ t: "skipHistory" });
  assert.deepEqual(w.sent, [{ t: "skipHistory" }]);
  // Stop goes on in any phase (the core keeps the state).
  w.emit(hp("importing"));
  r.act({ t: "stopHistory" });
  assert.deepEqual(w.sent.at(-1), { t: "stopHistory" });
});

test("mark_read_needs_the_shell_page_visible", async () => {
  const { env, w, r } = await chatWithAttachments("a.png");
  setVisibility(env, "hidden");
  r.act({ t: "markRead", convId: "c" }); // the renderer claims it was seen
  assert.deepEqual(w.sent, []);
  setVisibility(env, "visible");
  r.act({ t: "markRead", convId: "c" });
  assert.deepEqual(w.sent, [{ t: "markRead", convId: "c" }]);
});

test("conversation_announced_mid_import_becomes_actionable", async () => {
  // Worker -> shell: a conversation first announced by an import batch (not by the
  // initial list) can be opened and written to.
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("live"));
  r.act({ t: "openConversation", id: "imported" });
  assert.deepEqual(w.sent, [], "unknown before the batch");
  w.emit(convs("imported"));
  r.act({ t: "openConversation", id: "imported" });
  r.act({ t: "sendText", convId: "imported", text: "hi" });
  r.act({ t: "setAutoKeep", convId: "imported", on: true });
  assert.deepEqual(w.sent, [
    { t: "openConversation", convId: "imported" },
    { t: "sendText", convId: "imported", text: "hi" },
    { t: "setAutoKeep", convId: "imported", on: true },
  ]);
});

// ---- media picker ----

const TABLE = { t: "mediaBacklog", status: "ready", days: [{ daysBack: 1, count: 2, bytes: 300 }], remainingCapBytes: 1000, maxDays: 1 };

test("media_requests_are_forwarded_one_at_a_time_on_the_chats_screen", async () => {
  const { w, r } = await chatWithAttachments("a.png");
  r.act({ t: "mediaBacklog" });
  r.act({ t: "mediaBacklog" }); // one in flight
  r.act({ t: "loadMedia", days: 1, maxBytes: 300 });
  r.act({ t: "loadMedia", days: 1, maxBytes: 300 });
  r.act({ t: "stopMediaLoad" });
  r.act({ t: "stopMediaLoad" });
  r.act({ t: "loadMedia", days: 46, maxBytes: 300 }); // invalid
  r.act({ t: "mediaBacklog", extra: 1 }); // invalid
  assert.deepEqual(w.sent, [{ t: "mediaBacklog" }, { t: "loadMedia", days: 1, maxBytes: 300 }, { t: "stopMediaLoad" }]);
  // Each answer frees its slot; "unreadable" on its own (after unlock) does not answer a load.
  w.sent.length = 0;
  w.emit({ t: "mediaBacklog", status: "waiting" });
  w.emit({ t: "mediaLoadState", state: "unreadable" });
  w.emit({ t: "mediaLoadState", state: "stopFailed" });
  r.act({ t: "mediaBacklog" });
  r.act({ t: "loadMedia", days: 1, maxBytes: 300 });
  r.act({ t: "stopMediaLoad" });
  assert.deepEqual(w.sent, [{ t: "mediaBacklog" }, { t: "stopMediaLoad" }]);
  w.emit({ t: "mediaLoadState", state: "alreadyRunning" });
  r.act({ t: "loadMedia", days: 1, maxBytes: 300 });
  assert.deepEqual(w.sent.at(-1), { t: "loadMedia", days: 1, maxBytes: 300 });
  // Not on another screen; a lock forgets what was in flight.
  w.emit({ t: "state", state: "link" });
  w.sent.length = 0;
  r.act({ t: "mediaBacklog" });
  r.act({ t: "stopMediaLoad" });
  assert.deepEqual(w.sent, []);
  w.emit({ t: "state", state: "chats" });
  r.act({ t: "mediaBacklog" });
  r.act({ t: "loadMedia", days: 1, maxBytes: 300 });
  assert.deepEqual(w.sent, [{ t: "mediaBacklog" }, { t: "loadMedia", days: 1, maxBytes: 300 }]);
});

test("media_events_reach_the_renderer_and_malformed_ones_do_not", async () => {
  const { w, r } = await chatWithAttachments("a.png");
  const good = [
    TABLE, { t: "mediaBackfill", done: 1, total: 2 },
    { t: "mediaLoadProgress", done: 1, total: 2, bytesDone: 3, bytesTotal: 4, failed: 0 },
    { t: "mediaLoadDone", kept: 1, failed: 1 }, { t: "mediaLoadState", state: "stopped" },
  ];
  const n = r.got.length;
  for (const e of good) w.emit(e);
  w.emit({ ...TABLE, days: [{ daysBack: 1, count: 2, bytes: 300, fileName: "x" }] });
  w.emit({ t: "mediaLoadDone", kept: 1, failed: 1, extra: 1 });
  assert.deepEqual(r.got.slice(n), good);
});

test("retry_group_send_only_while_the_group_may_send", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "conversations", items: [group("ok")] });
  const m = { id: "me.5", convId: "g:abc", sender: "me", ts: 5, body: "hi", outgoing: true, status: "sent", attachments: [],
    notDelivered: 1, notDeliveredNames: ["Unknown member"] };
  r.act({ t: "openConversation", id: "g:abc" });
  w.emit({ t: "messages", convId: "g:abc", append: false, items: [m] });
  w.sent.length = 0;
  for (const s of ["loading", "unavailable", "not-member", "admins-only", "pending", "ended"]) {
    w.emit({ t: "conversations", items: [group(s)] });
    r.act({ t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
  }
  assert.deepEqual(w.sent.filter((c) => c.t === "retryGroupSend"), []);
  w.emit({ t: "conversations", items: [group("ok")] });
  r.act({ t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
  assert.deepEqual(w.sent.at(-1), { t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
});

const sendAct = (over = {}) => ({
  t: "sendAttachment", convId: "c", bytes: Uint8Array.from([7, 7, 7, 7]).buffer, fileName: "a.pdf", width: 0, height: 0,
  caption: null, retryOf: null, ...over,
});

test("renderer_send_attachment_is_forwarded_with_transfer", async () => {
  const { w, r } = await chatWithAttachments("a.png");
  // The open conversation and another known one (the send queue survives a chat switch).
  for (const convId of ["c", "d"]) {
    const a = sendAct({ convId, caption: "look", retryOf: "me.4", width: 640, height: 480 });
    r.act(a);
    const cmd = w.sent.at(-1);
    assert.deepEqual({ ...cmd, bytes: null }, { ...a, bytes: null });
    assert.equal(cmd.bytes, a.bytes, "the same buffer, never a copy");
    assert.equal(w.transfers.at(-1).length, 1);
    assert.equal(w.transfers.at(-1)[0], a.bytes, "moved to the worker in the transfer list");
    assert.deepEqual([...new Uint8Array(a.bytes)], [7, 7, 7, 7], "a forwarded buffer is not wiped");
    w.emit({ t: "attachmentSendDone", convId, notSaved: false }); // one send at a time
  }
  r.act({ t: "cancelAttachmentSend", convId: "d" });
  assert.deepEqual(w.sent.at(-1), { t: "cancelAttachmentSend", convId: "d" });
  // Nothing else is transferred.
  assert.deepEqual(w.transfers.at(-1) ?? [], []);
});

test("refused_renderer_send_is_wiped_and_not_forwarded", async () => {
  // Review Focus 4.
  const { MAX_SEND_ATTACHMENT_BYTES } = await import("../build/protocol.js");
  const { env, w, r } = await chatWithAttachments("a.png");
  const wiped = (b) => new Uint8Array(b).every((x) => x === 0);
  const unknown = sendAct({ convId: "attacker-aci" });
  r.act(unknown);
  assert.ok(wiped(unknown.bytes), "unknown conversation: wiped");
  const extra = { ...sendAct(), contentType: "image/png" };
  r.act(extra);
  assert.ok(wiped(extra.bytes), "malformed: wiped");
  const big = new ArrayBuffer(MAX_SEND_ATTACHMENT_BYTES + 1);
  const view = new Uint8Array(big);
  view[0] = 1; view[view.length >> 1] = 1; view[view.length - 1] = 1;
  r.act(sendAct({ bytes: big }));
  assert.deepEqual([view[0], view[view.length >> 1], view[view.length - 1]], [0, 0, 0], "oversize: wiped");
  // A typed array is not a buffer of this message: refused, nothing is read through it.
  // Its underlying ArrayBuffer is zero-filled all the same (M14), a DataView's too.
  const typed = Uint8Array.from([5, 5]);
  r.act(sendAct({ bytes: typed }));
  assert.ok(wiped(typed.buffer), "typed array: its buffer wiped");
  const dv = new DataView(Uint8Array.from([6, 6, 6]).buffer);
  r.act(sendAct({ bytes: dv }));
  assert.ok(wiped(dv.buffer), "DataView: its buffer wiped");
  // A getter is never called.
  let read = false;
  const getter = sendAct();
  Object.defineProperty(getter, "bytes", { get: () => { read = true; return new ArrayBuffer(4); }, enumerable: true });
  r.act(getter);
  assert.equal(read, false);
  r.act({ t: "cancelAttachmentSend", convId: "attacker-aci" });
  assert.deepEqual(w.sent, []);
  // Not on the pair screen (after a lock nothing is known either).
  w.emit({ t: "state", state: "pair" });
  const r2 = env.renderers.at(-1);
  const onPair = sendAct();
  r2.act(onPair);
  assert.ok(wiped(onPair.bytes), "pair screen: wiped");
  r2.act({ t: "cancelAttachmentSend", convId: "c" });
  assert.deepEqual(w.sent, []);
});

test("send_attachment_is_refused_off_the_chats_screen_even_for_a_conversation_once_known", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "link" });
  const a = sendAct();
  r.act(a);
  assert.ok(new Uint8Array(a.bytes).every((x) => x === 0));
  assert.deepEqual(w.sent, []);
});

test("send_events_are_forwarded_for_known_conversations_only", async () => {
  const { w, r } = await chatWithAttachments("a.png");
  const evs = (convId) => [
    { t: "attachmentSendStarted", convId, messageId: "me.9" },
    { t: "attachmentProgress", convId, sent: 1, total: 2 },
    { t: "attachmentSendDone", convId, notSaved: false },
    { t: "attachmentSendFailed", convId, error: "network", notSaved: true },
  ];
  // The open conversation and another known one.
  for (const convId of ["c", "d"]) {
    const n = r.got.length;
    for (const e of evs(convId)) w.emit(e);
    assert.deepEqual(r.got.slice(n), evs(convId));
  }
  const n = r.got.length;
  for (const e of evs("stranger")) w.emit(e);
  w.emit({ t: "attachmentSendFailed", convId: "c", error: "upload: https://cdn2.signal.org/x", notSaved: false });
  w.emit({ t: "attachmentSendStarted", convId: "c", messageId: "me.9", extra: 1 });
  assert.equal(r.got.length, n, "unknown conversations and malformed events are dropped");
});

test("remove_failed_message_is_forwarded_only_for_a_shown_message", async () => {
  const { env, w, r } = await chatWithAttachments("a.png");
  // "m1" is a shown message of the open conversation "c".
  r.act({ t: "removeFailedMessage", convId: "c", messageId: "m1" });
  assert.deepEqual(w.sent, [{ t: "removeFailedMessage", convId: "c", messageId: "m1" }]);
  w.sent.length = 0;
  r.act({ t: "removeFailedMessage", convId: "c", messageId: "not-shown" });
  r.act({ t: "removeFailedMessage", convId: "d", messageId: "m1" }); // known, not open
  r.act({ t: "removeFailedMessage", convId: "attacker-aci", messageId: "m1" });
  r.act({ t: "removeFailedMessage", convId: "c", messageId: "m1", extra: 1 });
  assert.deepEqual(w.sent, []);
  // Each dropped (well-formed) one is answered as refused, so its Remove does not stay disabled (M7).
  const cant = { t: "error", where: "remove", code: "failed", message: "This message can't be removed." };
  assert.deepEqual(r.got.slice(-3), [cant, cant, cant]);
  assert.notDeepEqual(r.got.at(-4), cant, "the malformed one is not answered");
  // Once removed it is no longer addressable.
  w.emit({ t: "messageRemoved", convId: "c", messageId: "m1" });
  r.act({ t: "removeFailedMessage", convId: "c", messageId: "m1" });
  assert.deepEqual(w.sent, []);
  // Not after a lock.
  w.emit({ t: "messages", convId: "c", items: [msgWith("m2", "c")], append: true });
  w.emit({ t: "state", state: "pair" });
  env.renderers.at(-1).act({ t: "removeFailedMessage", convId: "c", messageId: "m2" });
  assert.deepEqual(w.sent, []);
});

test("send_after_the_shell_stopped_is_wiped_and_not_forwarded", async () => {
  const { env, w, r } = await chatWithAttachments("a.png");
  env.lostCb(); // another tab took the lock: stopped
  const n = w.sent.length; // the stop's lock
  const a = sendAct();
  r.act(a);
  assert.ok(new Uint8Array(a.bytes).every((x) => x === 0), "wiped");
  assert.equal(w.sent.length, n, "nothing posted to the worker");
  assert.ok(!w.sent.some((c) => c.t === "sendAttachment"));
});

test("send_without_a_worker_is_wiped_and_answered_once", async () => {
  const env = fakeEnv();
  const spawn = env.spawnWorker;
  env.spawnWorker = (cb) => { spawn.call(env, cb); return null; }; // events still arrive; no port to post to
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  const n = r.got.length;
  const a = sendAct();
  r.act(a);
  assert.ok(new Uint8Array(a.bytes).every((x) => x === 0), "wiped");
  assert.deepEqual(r.got.slice(n), [{ t: "attachmentSendFailed", convId: "c", error: "send failed", notSaved: false }]);
});

test("send_whose_transfer_throws_is_wiped", async () => {
  const { w, r } = await chatWithAttachments("a.png");
  w.post = (c, transfer) => {
    if (transfer) throw new Error("DataCloneError");
    w.sent.push(c);
  };
  const n = r.got.length;
  const a = sendAct();
  r.act(a);
  assert.ok(new Uint8Array(a.bytes).every((x) => x === 0), "wiped");
  assert.deepEqual(w.sent, []);
  assert.deepEqual(r.got.slice(n), [{ t: "attachmentSendFailed", convId: "c", error: "send failed", notSaved: false }],
    "answered exactly once, so the renderer's queue moves on");
  // Not taken as in flight: the next send is forwarded once posting works.
  w.post = (c, transfer) => { w.sent.push(c); w.transfers.push(transfer); };
  const b = sendAct();
  r.act(b);
  assert.equal(w.sent.at(-1)?.bytes, b.bytes);
});

test("send_events_are_not_forwarded_off_the_chats_screen", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  w.emit({ t: "state", state: "link" });
  w.emit(convs("c")); // a conversation announced while linking
  const r = env.renderers.at(-1);
  const n = r.got.length;
  for (const e of [
    { t: "attachmentSendStarted", convId: "c", messageId: "me.9" },
    { t: "attachmentProgress", convId: "c", sent: 1, total: 2 },
    { t: "attachmentSendDone", convId: "c", notSaved: false },
    { t: "attachmentSendFailed", convId: "c", error: "network", notSaved: false },
  ]) w.emit(e);
  assert.deepEqual(r.got.slice(n).filter((u) => u.t.startsWith("attachment")), []);
});

const busy = (convId) => ({ t: "attachmentSendFailed", convId, error: "upload in progress", notSaved: false });
const sends = (w) => w.sent.filter((c) => c.t === "sendAttachment");

test("one_attachment_send_at_a_time_across_conversations", async () => {
  const { w, r } = await chatWithAttachments("a.png");
  r.act(sendAct({ convId: "c" }));
  assert.equal(sends(w).length, 1);
  const second = sendAct({ convId: "d" });
  const n = r.got.length;
  r.act(second);
  assert.equal(sends(w).length, 1, "a second send is not forwarded");
  assert.ok(new Uint8Array(second.bytes).every((x) => x === 0), "its buffer is wiped");
  assert.deepEqual(r.got.slice(n), [busy("d")], "the renderer is told it is refused");
  // The same conversation too.
  r.act(sendAct({ convId: "c" }));
  assert.equal(sends(w).length, 1);
  assert.deepEqual(r.got.at(-1), busy("c"));
  // Cancel is unaffected.
  r.act({ t: "cancelAttachmentSend", convId: "c" });
  assert.deepEqual(w.sent.at(-1), { t: "cancelAttachmentSend", convId: "c" });
  // Progress and start do not free the slot.
  w.emit({ t: "attachmentSendStarted", convId: "c", messageId: "me.9" });
  w.emit({ t: "attachmentProgress", convId: "c", sent: 1, total: 2 });
  r.act(sendAct({ convId: "d" }));
  assert.equal(sends(w).length, 1);
});

test("the_next_send_is_forwarded_after_done_or_failed", async () => {
  const { w, r } = await chatWithAttachments("a.png");
  r.act(sendAct({ convId: "c" }));
  w.emit({ t: "attachmentSendDone", convId: "c", notSaved: false });
  r.act(sendAct({ convId: "d" }));
  assert.equal(sends(w).length, 2, "forwarded after done");
  // Done for another conversation does not free d's slot.
  w.emit({ t: "attachmentSendDone", convId: "c", notSaved: false });
  r.act(sendAct({ convId: "c" }));
  assert.equal(sends(w).length, 2);
  w.emit({ t: "attachmentSendFailed", convId: "d", error: "network", notSaved: false });
  r.act(sendAct({ convId: "c" }));
  assert.equal(sends(w).length, 3, "forwarded after failed");
});

test("a_busy_refusal_naming_another_conversation_does_not_free_the_slot", async () => {
  const { w, r } = await chatWithAttachments("a.png");
  r.act(sendAct({ convId: "c" }));
  w.emit(busy("d"));
  r.act(sendAct({ convId: "d" }));
  assert.equal(sends(w).length, 1);
  // A busy refusal of the in-flight conversation itself does end that send.
  w.emit(busy("c"));
  r.act(sendAct({ convId: "d" }));
  assert.equal(sends(w).length, 2);
});

test("a_lock_frees_the_send_slot", async () => {
  const { env, w, r } = await chatWithAttachments("a.png");
  r.act(sendAct({ convId: "c" }));
  r.act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  env.renderers.at(-1).act(sendAct({ convId: "c" }));
  assert.equal(sends(w).length, 2, "a new session sends again");
});

test("lock_wipes_the_old_renderer_before_destroying_it", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  const first = env.renderers[0];
  first.act({ t: "lock" });
  // The session ends (the user's lock, or one from the vault): the pair screen remounts.
  w.emit({ t: "state", state: "pair" });
  assert.deepEqual(first.got.at(-1), { t: "wipe" }, "the old renderer is told to zero-fill first");
  assert.equal(first.destroyed, false, "not destroyed in the same task");
  assert.equal(first.hidden, true, "hidden at once");
  const second = env.renderers[1];
  assert.ok(!second.got.some((u) => u.t === "wipe"), "the fresh one gets no wipe");
  // While it waits, the old renderer is no longer heard; a file it sends is zero-filled.
  const a = sendAct();
  first.act(a);
  first.act({ t: "lock" });
  assert.ok(new Uint8Array(a.bytes).every((x) => x === 0));
  assert.ok(!w.sent.some((c) => c.t === "sendAttachment"));
  assert.equal(w.sent.filter((c) => c.t === "lock").length, 1, "the retired renderer's lock is ignored");
  await sleep(0);
  assert.equal(first.destroyed, true, "destroyed in a later task");
});

test("stop_wipes_the_renderer_before_destroying_it", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  w.emit({ t: "state", state: "chats" });
  const [r] = env.renderers;
  // The real port hides its iframe; the shell's own screen must not remove it before the wipe ran.
  const frame = env.doc.createElement("iframe");
  env.doc.body.appendChild(frame);
  r.hide = () => { r.hidden = true; frame.hidden = true; };
  env.lostCb();
  assert.deepEqual(r.got.at(-1), { t: "wipe" });
  assert.ok(env.doc.body.contains(frame), "the hidden frame is kept until its destroy");
  assert.match(env.doc.body.textContent, /open in another tab/);
  assert.equal(r.destroyed, false);
  await sleep(0);
  assert.equal(r.destroyed, true);
});

test("send_for_an_unknown_conversation_on_the_chats_screen_is_answered", async () => {
  const { w, r } = await chatWithAttachments("a.png");
  const a = sendAct({ convId: "attacker-aci" });
  r.act(a);
  assert.ok(new Uint8Array(a.bytes).every((x) => x === 0), "wiped first");
  assert.deepEqual(r.got.at(-1), { t: "attachmentSendFailed", convId: "attacker-aci", error: "send failed", notSaved: false },
    "answered, so the renderer's queue does not wait for ever (M6)");
  assert.ok(!w.sent.some((c) => c.t === "sendAttachment"));
});

/**
 * A hidden frame in the body (as the real port's hidden iframe) and a log of every way it
 * could leave the document: its own remove(), the body's removeChild/replaceChildren with
 * it, or being moved (append/prepend/insertBefore/replaceChildren take it out first).
 */
function trackedFrame(env, r) {
  const body = env.doc.body;
  const frame = env.doc.createElement("iframe");
  body.appendChild(frame);
  r.hide = () => { r.hidden = true; frame.hidden = true; };
  const detached = [];
  const ownRemove = frame.remove.bind(frame);
  frame.remove = () => { detached.push("frame.remove"); ownRemove(); };
  for (const m of ["removeChild", "replaceChildren", "append", "prepend", "insertBefore", "replaceChild"]) {
    const orig = body[m].bind(body);
    body[m] = (...args) => {
      // insertBefore(node, ref): only `node` moves; replaceChild(new, old): both leave their place.
      const moved = m === "insertBefore" ? [args[0]] : args;
      if (moved.includes(frame)) detached.push("body." + m);
      return orig(...args);
    };
  }
  const watch = () => { if (frame.parentNode !== body) detached.push("parent changed"); };
  return { frame, detached, watch };
}

test("stop_never_detaches_a_retiring_frame", async () => {
  for (const how of ["otherTab", "integrityAlert", "otherTab then integrityAlert"]) {
    const env = fakeEnv();
    await S.startShell(env);
    env.workers[0].emit({ t: "state", state: "chats" });
    const [r] = env.renderers;
    const t = trackedFrame(env, r);
    if (how.startsWith("otherTab")) env.lostCb();
    else env.alertCb({ type: "integrity-alert" });
    t.watch();
    if (how.endsWith("then integrityAlert")) {
      env.alertCb({ type: "integrity-alert" }); // an alert always wins: ownScreen again
      t.watch();
    }
    assert.deepEqual(r.got.at(-1), { t: "wipe" }, how);
    assert.deepEqual(t.detached, [], `${how}: the frame never left the document before its destroy`);
    assert.ok(env.doc.body.firstElementChild?.matches("section.shell-card"), `${how}: the card is first`);
    assert.match(env.doc.body.textContent, how.includes("integrity") ? /could not be verified/ : /open in another tab/);
    await sleep(0);
    assert.equal(r.destroyed, true, how);
  }
});

test("retire_hides_the_frame_even_when_the_wipe_post_throws", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  env.workers[0].emit({ t: "state", state: "chats" });
  const [r] = env.renderers;
  r.post = () => { throw new Error("port closed"); };
  env.lostCb();
  assert.equal(r.hidden, true);
  await sleep(0);
  assert.equal(r.destroyed, true);
});

const picture = (convId, bytes = Uint8Array.from([0xff, 0xd8, 0xff]).buffer) => ({ t: "picture", convId, bytes });
const zeroed = (b) => new Uint8Array(b).every((x) => x === 0);

/** Chats screen with conversations a, b and c known. */
async function chatsWith(...ids) {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs(...(ids.length ? ids : ["a", "b", "c"])));
  w.sent.length = 0;
  return { env, w, r };
}

test("pictures_request_filtered_to_known", async () => {
  const { w, r } = await chatsWith();
  r.act({ t: "pictures", ids: ["a", "attacker-aci", "c"], open: false });
  assert.deepEqual(w.sent, [{ t: "pictures", ids: ["a", "c"], open: false }], "unknown ids never reach the worker");
  // Nothing known asked for: no id is forwarded, only an empty view (M3), once the window closes.
  r.act({ t: "pictures", ids: ["attacker-aci"], open: false });
  r.act({ t: "pictures", ids: [], open: false });
  assert.equal(w.sent.length, 1);
  // A malformed request is dropped by the parser.
  r.act({ t: "pictures", ids: ["a", "a"], open: false });
  r.act({ t: "pictures", ids: ["a"], x: 1, open: false });
  assert.equal(w.sent.length, 1);
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  assert.deepEqual(w.sent, [{ t: "pictures", ids: ["a", "c"], open: false }, { t: "pictures", ids: [], open: false }]);
});

test("picture_forwarded_only_for_requested_ids", async () => {
  const { w, r } = await chatsWith();
  r.act({ t: "pictures", ids: ["a", "b", "zz"], open: false });
  const e = picture("a");
  const buf = e.bytes;
  w.emit(e);
  assert.deepEqual(r.got.at(-1), { t: "picture", convId: "a", bytes: buf });
  assert.equal(r.got.at(-1).bytes, buf, "the same buffer, moved on");
  assert.deepEqual(r.transfers.at(-1), [buf], "transferred to the renderer");
  w.emit({ t: "picture", convId: "b", bytes: null });
  assert.deepEqual(r.got.at(-1), { t: "picture", convId: "b", bytes: null });
  assert.equal(r.transfers.at(-1), undefined, "no transfer list without bytes");
  // An unrequested id (known or not) is wiped and not forwarded.
  const n = r.got.length;
  const c = picture("c");
  const zz = picture("zz");
  w.emit(c);
  w.emit(zz);
  assert.equal(r.got.length, n);
  assert.ok(zeroed(c.bytes) && zeroed(zz.bytes), "dropped bytes are zero-filled");
  // The latest request replaces the set: "a" is no longer asked for.
  r.act({ t: "pictures", ids: ["c"], open: false });
  const a2 = picture("a");
  w.emit(a2);
  assert.equal(r.got.length, n);
  assert.ok(zeroed(a2.bytes));
  w.emit(picture("c"));
  assert.equal(r.got.at(-1).convId, "c");
  // A request with no known id clears the set too.
  r.act({ t: "pictures", ids: ["zz"], open: false });
  const c2 = picture("c");
  w.emit(c2);
  assert.equal(r.got.at(-1).t === "picture" && r.got.at(-1).bytes === c2.bytes, false);
  assert.ok(zeroed(c2.bytes));
});

test("pictures_off_chats_dropped", async () => {
  const { env, w, r } = await chatsWith();
  r.act({ t: "pictures", ids: ["a"], open: false });
  w.sent.length = 0;
  // Locked: the set is forgotten; a late picture for the old renderer is wiped and dropped.
  r.act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  const fresh = env.renderers.at(-1);
  assert.notEqual(fresh, r);
  const late = picture("a");
  w.emit(late);
  assert.ok(!r.got.some((u) => u.t === "picture" && u.bytes === late.bytes), "not to the retired renderer");
  assert.ok(!fresh.got.some((u) => u.t === "picture"), "not to the fresh one");
  assert.ok(zeroed(late.bytes));
  // Off the chats screen a request is not forwarded.
  fresh.act({ t: "pictures", ids: ["a"], open: false });
  w.emit({ t: "state", state: "link" });
  fresh.act({ t: "pictures", ids: ["a"], open: false });
  assert.ok(!w.sent.some((c) => c.t === "pictures"));
  // Back on chats: the old request is not remembered (forgetSession cleared it).
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("a"));
  const again = picture("a");
  w.emit(again);
  assert.ok(!fresh.got.some((u) => u.t === "picture"));
  assert.ok(zeroed(again.bytes));
  // Asked for again on chats, then the screen leaves chats: dropped and wiped.
  fresh.act({ t: "pictures", ids: ["a"], open: false });
  assert.deepEqual(w.sent.at(-1), { t: "pictures", ids: ["a"], open: false });
  w.emit({ t: "state", state: "link" });
  const off = picture("a");
  w.emit(off);
  assert.ok(!fresh.got.some((u) => u.t === "picture"));
  assert.ok(zeroed(off.bytes));
});

test("picture_after_the_shell_stopped_is_wiped", async () => {
  const { env, w, r } = await chatsWith();
  r.act({ t: "pictures", ids: ["a"], open: false });
  env.lostCb(); // another tab took over: the renderer is retired
  const e = picture("a");
  w.emit(e);
  assert.ok(!r.got.some((u) => u.t === "picture"));
  assert.ok(zeroed(e.bytes));
});

test("pictures_requests_are_coalesced_to_one_per_window", async () => {
  const { w, r } = await chatsWith("a", "b", "c", "d");
  for (let i = 0; i < 10; i++) r.act({ t: "pictures", ids: i % 2 ? ["a", "b"] : ["c"], open: false });
  r.act({ t: "pictures", ids: ["d", "zz", "b"], open: false });
  assert.deepEqual(w.sent, [{ t: "pictures", ids: ["c"], open: false }], "the first goes at once");
  // The set takes effect at once, before the pending request is sent.
  const e = picture("d");
  w.emit(e);
  assert.equal(r.got.at(-1).bytes, e.bytes);
  const old = picture("c");
  w.emit(old);
  assert.ok(zeroed(old.bytes), "no longer asked for");
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  assert.deepEqual(w.sent, [{ t: "pictures", ids: ["c"], open: false }, { t: "pictures", ids: ["d", "b"], open: false }],
    "the latest set, once, when the window closes");
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  assert.equal(w.sent.length, 2, "nothing more");
  // After a quiet window the next request goes at once again.
  r.act({ t: "pictures", ids: ["a"], open: false });
  assert.deepEqual(w.sent.at(-1), { t: "pictures", ids: ["a"], open: false });
});

test("pictures_open_flag_is_forwarded_and_kept_with_its_first_id", async () => {
  const { w, r } = await chatsWith("a", "b");
  r.act({ t: "openConversation", id: "a" });
  w.sent.length = 0;
  r.act({ t: "pictures", ids: ["a", "b"], open: true });
  assert.deepEqual(w.sent, [{ t: "pictures", ids: ["a", "b"], open: true }]);
  // Coalesced: the latest request's flag wins.
  r.act({ t: "pictures", ids: ["b"], open: true });
  r.act({ t: "pictures", ids: ["a", "b"], open: false });
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  assert.deepEqual(w.sent.at(-1), { t: "pictures", ids: ["a", "b"], open: false });
  // An open first id the shell does not know is dropped, and the flag with it.
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  r.act({ t: "pictures", ids: ["zz", "a"], open: true });
  assert.deepEqual(w.sent.at(-1), { t: "pictures", ids: ["a"], open: false });
  // A non-boolean flag never reaches the worker.
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  const n = w.sent.length;
  r.act({ t: "pictures", ids: ["a"], open: "yes" });
  r.act({ t: "pictures", ids: ["a"] });
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  assert.equal(w.sent.length, n);
});

test("pictures_open_flag_only_for_the_shells_open_chat", async () => {
  const { w, r } = await chatsWith("a", "g");
  r.act({ t: "openConversation", id: "a" });
  w.sent.length = 0;
  // A renderer claiming `open` for a known chat that is not the open one: forwarded as false.
  r.act({ t: "pictures", ids: ["g", "a"], open: true });
  assert.deepEqual(w.sent, [{ t: "pictures", ids: ["g", "a"], open: false }]);
  // The coalesced re-send is filtered the same way.
  r.act({ t: "pictures", ids: ["g"], open: true });
  r.act({ t: "pictures", ids: ["g", "a"], open: true });
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  assert.deepEqual(w.sent.at(-1), { t: "pictures", ids: ["g", "a"], open: false });
  // No chat open at all: never open.
  const fresh = await chatsWith("a", "g");
  fresh.r.act({ t: "pictures", ids: ["g"], open: true });
  assert.deepEqual(fresh.w.sent, [{ t: "pictures", ids: ["g"], open: false }]);
  // Once the shell has that chat open, the flag is kept.
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  r.act({ t: "openConversation", id: "g" });
  r.act({ t: "pictures", ids: ["g", "a"], open: true });
  assert.deepEqual(w.sent.at(-1), { t: "pictures", ids: ["g", "a"], open: true });
});

test("a_lock_during_the_pictures_window_sends_nothing", async () => {
  const { w, r } = await chatsWith();
  r.act({ t: "pictures", ids: ["a"], open: false });
  r.act({ t: "pictures", ids: ["b"], open: false });
  r.act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  assert.deepEqual(w.sent.filter((c) => c.t === "pictures"), [{ t: "pictures", ids: ["a"], open: false }]);
});

test("unlink_and_reset_forget_the_requested_pictures", async () => {
  for (const ev of [{ t: "unlinked" }, { t: "reset", ok: true }, { t: "reset", ok: false }]) {
    const { w, r } = await chatsWith();
    r.act({ t: "pictures", ids: ["a"], open: false });
    w.emit(ev);
    const e = picture("a");
    w.emit(e);
    assert.ok(!r.got.some((u) => u.t === "picture"), ev.t);
    assert.ok(zeroed(e.bytes), ev.t);
  }
});

test("an_empty_pictures_request_is_forwarded_so_the_core_view_clears", async () => {
  // M3: the renderer's view went empty (or holds no known id): the worker hears it, so the
  // core forgets its view set and queue.
  const { w, r } = await chatsWith();
  r.act({ t: "pictures", ids: ["a"], open: false });
  r.act({ t: "pictures", ids: [], open: false });
  assert.deepEqual(w.sent, [{ t: "pictures", ids: ["a"], open: false }]);
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  assert.deepEqual(w.sent, [{ t: "pictures", ids: ["a"], open: false }, { t: "pictures", ids: [], open: false }], "coalesced, still sent");
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  r.act({ t: "pictures", ids: ["zz"], open: false });
  assert.deepEqual(w.sent.at(-1), { t: "pictures", ids: [], open: false }, "no known id: an empty view");
  assert.equal(w.sent.length, 3);
});

test("stop_forgets_the_session_and_its_pending_pictures", async () => {
  // Another tab took over during a pictures window: the pending request never goes, and the
  // stopped shell holds no ids of the session.
  const { env, w, r } = await chatsWith();
  r.act({ t: "pictures", ids: ["a"], open: false });
  r.act({ t: "pictures", ids: ["b"], open: false });
  env.lostCb();
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  assert.deepEqual(w.sent.filter((c) => c.t === "pictures"), [{ t: "pictures", ids: ["a"], open: false }]);
});

// ---- notifications ----

const NOW = 1_000_000;
/** A fake NotifyEnv: `answers` queues request() results (an Error rejects); timers never fire. */
function fakeNotify(perm = "default", answers = []) {
  const n = {
    perm, answers, isHidden: true, requests: 0, shown: [], focused: 0, timers: 0,
    permission: () => n.perm,
    request: () => {
      n.requests++;
      const a = n.answers.length ? n.answers.shift() : "default";
      if (a === "granted" || a === "denied") n.perm = a;
      return a instanceof Error ? Promise.reject(a) : Promise.resolve(a);
    },
    show(text, onClick) {
      const x = { text: { ...text }, onClick, closed: false, close() { x.closed = true; } };
      n.shown.push(x);
      return x;
    },
    hidden: () => n.isHidden,
    focus: () => { n.focused++; },
    now: () => NOW,
    timerList: [],
    setTimer: (fn, ms) => {
      const tm = { fn, ms, cleared: false, fired: false };
      n.timers++;
      n.timerList.push(tm);
      return tm;
    },
    clearTimer: (tm) => { if (tm) tm.cleared = true; },
    /** Run the live timers of exactly `ms` (the notifier's 5 s window, the 60 s ask timeout). */
    fire(ms) {
      for (const tm of [...n.timerList]) {
        if (tm.ms === ms && !tm.cleared && !tm.fired) { tm.fired = true; tm.fn(); }
      }
    },
  };
  return n;
}

async function notifyChats(perm = "granted", answers = []) {
  const notify = fakeNotify(perm, answers);
  const env = fakeEnv({ notify });
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("a", "b"));
  w.sent.length = 0;
  return { env, w, r, notify };
}

/** The worker's "incoming" event: a newly stored incoming message (core messageAdded). */
const incoming = (convId) => ({ t: "incoming", convId });
const liveMessages = (convId, id, outgoing = false) => ({
  t: "messages", convId, append: true,
  items: [{ id, convId, sender: "s", ts: NOW, body: "hi", outgoing, status: outgoing ? "sent" : "received", attachments: [] }],
});
const notifyDialog = (env) => env.doc.querySelector("[role=dialog][aria-labelledby=notify-title]");
const tick = () => new Promise((res) => setTimeout(res, 0));
const notifyCmds = (w) => w.sent.filter((c) => c.t === "setNotify");

test("set_notify_granted_sends_command", async () => {
  const { w, r, notify } = await notifyChats("granted");
  r.act({ t: "setNotify", on: true });
  r.act({ t: "setNotify", on: false });
  r.act({ t: "setNotify", on: "yes" }); // invalid: dropped
  assert.deepEqual(notifyCmds(w), [{ t: "setNotify", on: true }, { t: "setNotify", on: false }]);
  assert.equal(notify.requests, 0, "no prompt when already granted");
  // Not yet granted: asked at once (in the click's activation); granted sends the command.
  const d = await notifyChats("default", ["granted"]);
  d.r.act({ t: "setNotify", on: true });
  assert.equal(d.notify.requests, 1, "requested synchronously");
  assert.deepEqual(notifyCmds(d.w), []);
  await tick();
  assert.deepEqual(notifyCmds(d.w), [{ t: "setNotify", on: true }]);
  // Turning off never asks.
  d.r.act({ t: "setNotify", on: false });
  assert.equal(d.notify.requests, 1);
});

test("notify_setting_reaches_the_renderer_on_chats_and_enables_the_notifier", async () => {
  const { w, r, notify } = await notifyChats("granted");
  w.emit({ t: "notifySetting", on: true });
  assert.deepEqual(r.got.filter((u) => u.t === "notifySetting"), [{ t: "notifySetting", on: true }]);
  w.emit(incoming("a"));
  assert.equal(notify.shown.length, 1);
  w.emit({ t: "notifySetting", on: false });
  assert.ok(notify.shown[0].closed, "off closes it");
  assert.deepEqual(r.got.filter((u) => u.t === "notifySetting").at(-1), { t: "notifySetting", on: false });
  w.emit(incoming("a"));
  assert.equal(notify.shown.length, 1);
  w.emit({ t: "notifySetting", on: true, x: 1 }); // invalid: dropped
  w.emit(incoming("a"));
  assert.equal(notify.shown.length, 1);

  // Reported on the link screen: kept, and told to the renderer once the chats screen shows.
  const notify2 = fakeNotify("granted");
  const env2 = fakeEnv({ notify: notify2 });
  await S.startShell(env2);
  const [w2] = env2.workers;
  const [r2] = env2.renderers;
  w2.emit({ t: "state", state: "pair" });
  w2.emit({ t: "notifySetting", on: true }); // locked: no session, ignored
  w2.emit({ t: "state", state: "link" });
  w2.emit({ t: "notifySetting", on: true });
  assert.deepEqual(r2.got.filter((u) => u.t === "notifySetting"), [], "not on the link screen");
  w2.emit(incoming("a"));
  assert.equal(notify2.shown.length, 0, "never on the link screen");
  w2.emit({ t: "state", state: "chats" });
  assert.deepEqual(r2.got.filter((u) => u.t === "notifySetting"), [{ t: "notifySetting", on: true }]);
  w2.emit(convs("a"));
  w2.emit(incoming("a"));
  assert.equal(notify2.shown.length, 1);
});

test("history_import_and_other_screens_never_notify", async () => {
  // Review Focus 1 (shell side): nothing while the import writes messages.
  const { w, notify } = await notifyChats("granted");
  w.emit({ t: "notifySetting", on: true });
  const hp = (phase) => ({ t: "historyProgress", phase, done: 0, total: 0, detail: null });
  w.emit(hp("importing"));
  for (let i = 0; i < 50; i++) w.emit(incoming("a"));
  assert.equal(notify.shown.length, 0);
  assert.equal(notify.timers, 0, "no window opened either");
  // Before the import (the import itself posts no message events): live messages notify.
  for (const phase of ["waiting", "downloading", "verifying", "done", "failed"]) {
    const x = await notifyChats("granted");
    x.w.emit({ t: "notifySetting", on: true });
    x.w.emit(hp(phase));
    x.w.emit(incoming("a"));
    assert.equal(x.notify.shown.length, 1, phase);
  }
});

test("only_the_incoming_event_notifies", async () => {
  // messages events (an openConversation page posted with append, updates, our own sends)
  // never notify: only the worker's "incoming" (core messageAdded, not ours) does.
  const { w, r, notify } = await notifyChats("granted");
  w.emit({ t: "notifySetting", on: true });
  w.emit(liveMessages("a", "m1")); // an openConversation page, or a messageUpdated
  w.emit(liveMessages("a", "m2", true)); // our own
  w.emit({ ...liveMessages("a", "m3"), append: false });
  assert.equal(notify.shown.length, 0);
  // A malformed event: nothing.
  for (const bad of [{ t: "incoming" }, { t: "incoming", convId: "a", x: 1 }, { t: "incoming", convId: 1 }]) w.emit(bad);
  assert.equal(notify.shown.length, 0);
  w.emit(incoming("a"));
  assert.equal(notify.shown.length, 1);
  assert.deepEqual(r.got.filter((u) => u.t === "incoming"), [], "never forwarded to the renderer");
});

test("a_queued_message_right_after_unlock_notifies_once", async () => {
  const notify = fakeNotify("granted");
  const env = fakeEnv({ notify });
  await S.startShell(env);
  const [w] = env.workers;
  w.emit({ t: "state", state: "pair" });
  // The unlock sequence, then the queue drained on connect.
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "themeSetting", setting: "dark" });
  w.emit({ t: "notifySetting", on: true });
  w.emit({ t: "connection", state: "online" });
  w.emit(convs("a"));
  w.emit(liveMessages("a", "q1"));
  w.emit(incoming("a"));
  w.emit(liveMessages("a", "q1")); // its messageUpdated (an auto-keep)
  assert.equal(notify.shown.length, 1);
  notify.fire(5000);
  assert.equal(notify.shown.length, 1, "nothing pending: no second one");
});

test("set_notify_denied_posts_blocked", async () => {
  // Review Focus 4: denied: the setting stays off, the renderer shows the note, no dialog.
  const { env, w, r, notify } = await notifyChats("default", ["denied"]);
  r.act({ t: "setNotify", on: true });
  await tick();
  assert.deepEqual(notifyCmds(w), []);
  assert.deepEqual(r.got.filter((u) => u.t === "notifyBlocked"), [{ t: "notifyBlocked" }]);
  assert.equal(notifyDialog(env), null);
  assert.equal(notify.requests, 1);
  // No Notification API: blocked at once, nothing asked.
  for (const n of [fakeNotify("unsupported"), undefined]) {
    const env2 = fakeEnv(n ? { notify: n } : {});
    await S.startShell(env2);
    const [w2] = env2.workers;
    const [r2] = env2.renderers;
    w2.emit({ t: "state", state: "chats" });
    r2.act({ t: "setNotify", on: true });
    await tick();
    assert.deepEqual(r2.got.filter((u) => u.t === "notifyBlocked"), [{ t: "notifyBlocked" }]);
    assert.deepEqual(notifyCmds(w2), []);
    if (n) assert.equal(n.requests, 0);
  }
});

test("request_rejected_opens_dialog_once", async () => {
  // Review Focus 4: a browser that refuses requestPermission from the click.
  const { env, w, r, notify } = await notifyChats("default", [new Error("no gesture"), "default"]);
  r.act({ t: "setNotify", on: true });
  await tick();
  const d = notifyDialog(env);
  assert.ok(d, "the shell's own dialog");
  assert.equal(d.querySelector("h2").textContent, "Allow notifications?");
  assert.deepEqual([...d.querySelectorAll("button")].map((b) => b.textContent), ["Not now", "Allow"]);
  assert.ok(r.inert);
  // Allow: the browser still says "default": no second dialog, nothing sent.
  d.querySelector("button.allow").click();
  assert.equal(notify.requests, 2);
  await tick();
  assert.equal(notifyDialog(env), null);
  assert.ok(!r.inert);
  assert.deepEqual(notifyCmds(w), []);
  assert.equal(notify.requests, 2, "no loop of prompts");

  // "default" from the first ask opens it too; Not now sends and asks nothing.
  const x = await notifyChats("default", ["default"]);
  x.r.act({ t: "setNotify", on: true });
  await tick();
  const d2 = notifyDialog(x.env);
  assert.ok(d2);
  d2.querySelector("button.cancel").click();
  assert.equal(notifyDialog(x.env), null);
  await tick();
  assert.deepEqual(notifyCmds(x.w), []);
  assert.equal(x.notify.requests, 1);
  assert.deepEqual(x.r.got.filter((u) => u.t === "notifyBlocked"), []);
  // A click while a request is still in flight asks nothing more.
  const y = await notifyChats("default", ["default"]);
  y.r.act({ t: "setNotify", on: true });
  y.r.act({ t: "setNotify", on: true });
  assert.equal(y.notify.requests, 1);
  await tick();
  assert.equal(y.env.doc.querySelectorAll("[aria-labelledby=notify-title]").length, 1);
});

test("dialog_allow_requests_again", async () => {
  const { env, w, r, notify } = await notifyChats("default", [new Error("no gesture"), "granted"]);
  r.act({ t: "setNotify", on: true });
  await tick();
  notifyDialog(env).querySelector("button.allow").click();
  assert.equal(notify.requests, 2, "asked again from the shell's own click");
  await tick();
  assert.deepEqual(notifyCmds(w), [{ t: "setNotify", on: true }]);
  assert.equal(notifyDialog(env), null);
  // Allow answered "denied": blocked.
  const x = await notifyChats("default", ["default", "denied"]);
  x.r.act({ t: "setNotify", on: true });
  await tick();
  notifyDialog(x.env).querySelector("button.allow").click();
  await tick();
  assert.deepEqual(x.r.got.filter((u) => u.t === "notifyBlocked"), [{ t: "notifyBlocked" }]);
  assert.deepEqual(notifyCmds(x.w), []);
  // A lock while the dialog is open closes it; a late answer does nothing.
  const z = await notifyChats("default", ["default", "granted"]);
  z.r.act({ t: "setNotify", on: true });
  await tick();
  const allow = notifyDialog(z.env).querySelector("button.allow");
  z.w.emit({ t: "state", state: "pair" });
  assert.equal(notifyDialog(z.env), null);
  allow.click(); // detached: nothing
  await tick();
  assert.deepEqual(notifyCmds(z.w), []);
});

test("a_late_permission_answer_after_a_lock_sends_nothing", async () => {
  const { env, w, r } = await notifyChats("default", ["granted"]);
  r.act({ t: "setNotify", on: true });
  w.emit({ t: "state", state: "pair" }); // locked before the browser answered
  w.emit({ t: "state", state: "chats" });
  await tick();
  assert.deepEqual(notifyCmds(w), []);
  assert.equal(notifyDialog(env), null);
});

test("click_opens_chat_only_if_known", async () => {
  const { w, r, notify } = await notifyChats("granted");
  w.emit({ t: "notifySetting", on: true });
  w.emit(incoming("a"));
  assert.equal(notify.shown.length, 1);
  notify.shown[0].onClick();
  assert.equal(notify.focused, 1);
  assert.ok(notify.shown[0].closed);
  assert.deepEqual(r.got.filter((u) => u.t === "openChat"), [{ t: "openChat", convId: "a" }]);
  // A conversation no longer known at click time (unlinked meanwhile): opens nothing.
  const x = await notifyChats("granted");
  x.w.emit({ t: "notifySetting", on: true });
  x.w.emit(incoming("a"));
  x.w.emit({ t: "state", state: "link" }); // forgets the session (and clears the notifier)
  x.w.emit({ t: "state", state: "chats" });
  x.w.emit({ t: "notifySetting", on: true });
  x.notify.shown[0].onClick();
  assert.deepEqual(x.r.got.filter((u) => u.t === "openChat"), []);
  // The open chat on screen: no notification; with the tab hidden: one (Review Focus 5).
  const v = await notifyChats("granted");
  v.w.emit({ t: "notifySetting", on: true });
  v.r.act({ t: "openConversation", id: "a" });
  v.notify.isHidden = false;
  v.w.emit(incoming("a"));
  assert.equal(v.notify.shown.length, 0);
  v.notify.isHidden = true;
  v.w.emit(incoming("a"));
  assert.equal(v.notify.shown.length, 1);
});

test("lock_clears_notifier_and_stale_click_opens_nothing", async () => {
  // Review Focus 3.
  const { env, w, r, notify } = await notifyChats("granted");
  w.emit({ t: "notifySetting", on: true });
  w.emit(incoming("a"));
  r.act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  assert.ok(notify.shown[0].closed, "closed on lock");
  // Locked: nothing notifies until the next unlock reports the setting.
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("a", "b"));
  w.emit(incoming("a"));
  assert.equal(notify.shown.length, 1);
  w.emit({ t: "notifySetting", on: true });
  const fresh = env.renderers.at(-1);
  notify.shown[0].onClick(); // stale, from the previous session
  assert.equal(notify.focused, 0);
  assert.deepEqual(fresh.got.filter((u) => u.t === "openChat"), []);
  assert.deepEqual(r.got.filter((u) => u.t === "openChat"), []);
  // Unlink, reset and a stop clear it too.
  for (const end of [(x) => x.w.emit({ t: "unlinked" }), (x) => x.w.emit({ t: "reset", ok: true }), (x) => x.env.lostCb()]) {
    const x = await notifyChats("granted");
    x.w.emit({ t: "notifySetting", on: true });
    x.w.emit(incoming("a"));
    end(x);
    assert.ok(x.notify.shown[0].closed);
    x.notify.shown[0].onClick();
    assert.equal(x.notify.focused, 0);
    assert.deepEqual(x.r.got.filter((u) => u.t === "openChat"), []);
  }
});

test("set_notify_off_chats_screen_dropped", async () => {
  const notify = fakeNotify("granted");
  const env = fakeEnv({ notify });
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  for (const state of ["pair", "link"]) {
    w.emit({ t: "state", state });
    r.act({ t: "setNotify", on: true });
    r.act({ t: "setNotify", on: false });
  }
  await tick();
  assert.deepEqual(notifyCmds(w), []);
  assert.deepEqual(r.got.filter((u) => u.t === "notifyBlocked"), []);
  // Not granted either: nothing asked off the chats screen.
  const n2 = fakeNotify("default");
  const env2 = fakeEnv({ notify: n2 });
  await S.startShell(env2);
  env2.workers[0].emit({ t: "state", state: "link" });
  env2.renderers[0].act({ t: "setNotify", on: true });
  assert.equal(n2.requests, 0);
});

const notifyUpdates = (r) => r.got.filter((u) => u.t === "notifySetting" || u.t === "notifyBlocked");

test("stored_on_but_denied_fails_closed", async () => {
  // I1: the vault says on, the browser says denied: the setting is stored off, the switch
  // shows off with the blocked note, and nothing notifies even if permission comes back.
  const { w, r, notify } = await notifyChats("denied");
  w.emit({ t: "notifySetting", on: true });
  assert.deepEqual(notifyCmds(w), [{ t: "setNotify", on: false }]);
  assert.deepEqual(notifyUpdates(r), [{ t: "notifySetting", on: false }, { t: "notifyBlocked" }]);
  notify.perm = "granted"; // granted again in the site settings
  w.emit(incoming("a"));
  assert.equal(notify.shown.length, 0, "off until switched on again");
  w.emit({ t: "notifySetting", on: false }); // the worker confirms: no second note
  assert.equal(r.got.filter((u) => u.t === "notifyBlocked").length, 1);
  assert.equal(notifyCmds(w).length, 1);
  // No Notification API at all: the same.
  const u = await notifyChats("unsupported");
  u.w.emit({ t: "notifySetting", on: true });
  assert.deepEqual(notifyCmds(u.w), [{ t: "setNotify", on: false }]);
  assert.deepEqual(notifyUpdates(u.r), [{ t: "notifySetting", on: false }, { t: "notifyBlocked" }]);
  // Granted: on, nothing stored.
  const g = await notifyChats("granted");
  g.w.emit({ t: "notifySetting", on: true });
  assert.deepEqual(notifyCmds(g.w), []);
  assert.deepEqual(notifyUpdates(g.r), [{ t: "notifySetting", on: true }]);
  // Reported on the link screen, posted on chats: the same check, then.
  const n2 = fakeNotify("denied");
  const env2 = fakeEnv({ notify: n2 });
  await S.startShell(env2);
  const [w2] = env2.workers;
  const [r2] = env2.renderers;
  w2.emit({ t: "state", state: "link" });
  w2.emit({ t: "notifySetting", on: true });
  assert.deepEqual(notifyUpdates(r2), []);
  w2.emit({ t: "state", state: "chats" });
  assert.deepEqual(notifyUpdates(r2), [{ t: "notifySetting", on: false }, { t: "notifyBlocked" }]);
  assert.deepEqual(notifyCmds(w2), [{ t: "setNotify", on: false }]);
});

test("stored_on_but_permission_reset_to_ask_turns_off_without_the_note", async () => {
  // M2: "default" is not a block: off, no note (a click will prompt).
  const { w, r, notify } = await notifyChats("default", ["granted"]);
  w.emit({ t: "notifySetting", on: true });
  assert.deepEqual(notifyCmds(w), [{ t: "setNotify", on: false }]);
  assert.deepEqual(notifyUpdates(r), [{ t: "notifySetting", on: false }]);
  w.emit(incoming("a"));
  assert.equal(notify.shown.length, 0);
  r.act({ t: "setNotify", on: true });
  assert.equal(notify.requests, 1, "the switch prompts");
});

test("a_failed_show_stores_off_and_says_unsupported_once", async () => {
  const { w, r, notify } = await notifyChats("granted");
  notify.show = () => null; // e.g. the constructor throws (Android)
  w.emit({ t: "notifySetting", on: true });
  w.emit(incoming("a"));
  assert.deepEqual(notifyCmds(w), [{ t: "setNotify", on: false }]);
  assert.deepEqual(r.got.filter((u) => u.t === "notifyUnsupported"), [{ t: "notifyUnsupported" }]);
  assert.deepEqual(r.got.filter((u) => u.t === "notifyBlocked"), [], "not a permission block");
  assert.deepEqual(r.got.filter((u) => u.t === "notifySetting").at(-1), { t: "notifySetting", on: false });
  notify.fire(5000);
  w.emit(incoming("b"));
  notify.fire(5000);
  w.emit(incoming("a"));
  assert.equal(r.got.filter((u) => u.t === "notifyUnsupported").length, 1);
  assert.equal(notifyCmds(w).length, 1, "stored off once");
});

test("after_a_failed_show_switching_on_stores_nothing", async () => {
  const { env, w, r, notify } = await notifyChats("granted");
  notify.show = () => null;
  w.emit({ t: "notifySetting", on: true });
  w.emit(incoming("a"));
  w.emit({ t: "notifySetting", on: false }); // the worker confirms off
  const n = r.got.length;
  r.act({ t: "setNotify", on: true });
  assert.deepEqual(notifyCmds(w), [{ t: "setNotify", on: false }], "no on stored");
  assert.deepEqual(r.got.slice(n).filter((u) => u.t.startsWith("notify")),
    [{ t: "notifyUnsupported" }, { t: "notifySetting", on: false }]);
  assert.equal(notify.requests, 0);
  // A new session tries again.
  r.act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "state", state: "chats" });
  env.renderers.at(-1).act({ t: "setNotify", on: true });
  assert.deepEqual(notifyCmds(w).at(-1), { t: "setNotify", on: true });
});

test("fail_closed_is_sent_at_most_once_per_session", async () => {
  // A worker whose setNotify(false) fails re-posts on: no loop of commands.
  const { env, w, r, notify } = await notifyChats("denied");
  const post = w.post;
  let echoes = 0;
  w.post = (c, t) => {
    post(c, t);
    if (c.t === "setNotify" && echoes++ < 50) w.emit({ t: "notifySetting", on: true });
  };
  w.emit({ t: "notifySetting", on: true });
  assert.deepEqual(notifyCmds(w), [{ t: "setNotify", on: false }]);
  assert.equal(echoes, 1);
  assert.deepEqual(r.got.filter((u) => u.t === "notifySetting").at(-1), { t: "notifySetting", on: false });
  notify.perm = "granted";
  w.emit(incoming("a"));
  assert.equal(notify.shown.length, 0, "kept off locally");
  // The next session may send it once again.
  notify.perm = "denied";
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "notifySetting", on: true });
  assert.equal(notifyCmds(w).length, 2);
  assert.ok(env.renderers.length >= 1);
});

test("switching_on_with_a_stale_on_fails_closed", async () => {
  const { w, r, notify } = await notifyChats("granted");
  w.emit({ t: "notifySetting", on: true });
  notify.perm = "denied"; // revoked in the site settings meanwhile
  r.act({ t: "setNotify", on: true });
  assert.deepEqual(notifyCmds(w), [{ t: "setNotify", on: false }]);
  assert.deepEqual(r.got.filter((u) => u.t === "notifyBlocked"), [{ t: "notifyBlocked" }]);
  assert.equal(notify.requests, 0);
});

test("an_incoming_message_after_a_revocation_fails_closed", async () => {
  const { w, r, notify } = await notifyChats("granted");
  w.emit({ t: "notifySetting", on: true });
  notify.perm = "denied";
  w.emit(incoming("a"));
  assert.equal(notify.shown.length, 0);
  assert.deepEqual(notifyCmds(w), [{ t: "setNotify", on: false }]);
  assert.deepEqual(r.got.filter((u) => u.t === "notifyBlocked"), [{ t: "notifyBlocked" }]);
  w.emit(incoming("a"));
  assert.equal(notifyCmds(w).length, 1);
  // Reset to "ask": off without the note.
  const x = await notifyChats("granted");
  x.w.emit({ t: "notifySetting", on: true });
  x.notify.perm = "default";
  x.w.emit(incoming("a"));
  assert.deepEqual(notifyCmds(x.w), [{ t: "setNotify", on: false }]);
  assert.deepEqual(x.r.got.filter((u) => u.t === "notifyBlocked"), []);
});

test("the_ask_timeout_reposts_the_setting_on_chats_only", async () => {
  const { w, r, notify } = await notifyChats("default");
  w.emit({ t: "notifySetting", on: false });
  notify.request = () => { notify.requests++; return new Promise(() => {}); };
  r.act({ t: "setNotify", on: true });
  const n = r.got.filter((u) => u.t === "notifySetting").length;
  notify.fire(60_000);
  assert.deepEqual(r.got.filter((u) => u.t === "notifySetting").slice(n), [{ t: "notifySetting", on: false }]);
  // A stop before the timeout: nothing is posted.
  const x = await notifyChats("default");
  x.notify.request = () => new Promise(() => {});
  x.r.act({ t: "setNotify", on: true });
  const m = x.r.got.length;
  x.env.alertCb();
  x.notify.fire(60_000);
  assert.ok(!x.r.got.slice(m).some((u) => u.t === "notifySetting"));
});

test("a_permission_request_that_never_answers_times_out", async () => {
  const { env, w, r, notify } = await notifyChats("default");
  const answers = [];
  notify.request = () => { notify.requests++; return new Promise((res) => { answers.push(res); }); };
  r.act({ t: "setNotify", on: true });
  r.act({ t: "setNotify", on: true });
  assert.equal(notify.requests, 1, "one at a time");
  notify.fire(60_000);
  await tick();
  assert.equal(notifyDialog(env), null, "the timeout opens no dialog");
  assert.deepEqual(notifyCmds(w), []);
  r.act({ t: "setNotify", on: true });
  assert.equal(notify.requests, 2, "asking is possible again");
  answers[0]("granted"); // the first, timed-out request answers late: ignored
  await tick();
  assert.deepEqual(notifyCmds(w), []);
  answers[1]("granted"); // the current one: sent
  await tick();
  assert.deepEqual(notifyCmds(w), [{ t: "setNotify", on: true }]);
});

test("not_now_starts_a_cooldown", async () => {
  const { env, w, r, notify } = await notifyChats("default", ["default", "default", "granted"]);
  let t = NOW;
  notify.now = () => t;
  r.act({ t: "setNotify", on: true });
  await tick();
  notifyDialog(env).querySelector("button.cancel").click();
  // A renderer reopening the dialog in a loop: ignored for 10 s.
  for (let i = 0; i < 5; i++) r.act({ t: "setNotify", on: true });
  t += 9_999;
  r.act({ t: "setNotify", on: true });
  await tick();
  assert.equal(notify.requests, 1);
  assert.equal(notifyDialog(env), null);
  r.act({ t: "setNotify", on: false });
  assert.deepEqual(notifyCmds(w), [{ t: "setNotify", on: false }], "turning off is never held back");
  t += 1;
  r.act({ t: "setNotify", on: true });
  await tick();
  assert.equal(notify.requests, 2);
  assert.ok(notifyDialog(env), "asked again after the cooldown");
  // Escape is "Not now" too.
  const esc = new env.doc.defaultView.Event("keydown", { bubbles: true });
  Object.defineProperty(esc, "key", { value: "Escape" });
  notifyDialog(env).dispatchEvent(esc);
  assert.equal(notifyDialog(env), null);
  r.act({ t: "setNotify", on: true });
  assert.equal(notify.requests, 2, "cooling down again");
});

test("incoming_before_its_conversation_still_notifies", async () => {
  // The core emits messageAdded before conversationUpdated; at unlock it connects before
  // the list loads: a new conversation's first message comes before the shell knows it.
  const notify = fakeNotify("granted");
  const env = fakeEnv({ notify });
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "notifySetting", on: true });
  w.emit(incoming("new"));
  assert.equal(notify.shown.length, 1);
  // Clicked while still unknown: nothing opens.
  notify.shown[0].onClick();
  assert.equal(notify.focused, 1);
  assert.deepEqual(r.got.filter((u) => u.t === "openChat"), []);
  // Known by the time of the click: opened.
  notify.fire(5000);
  w.emit(incoming("new2"));
  w.emit(convs("new2"));
  notify.shown.at(-1).onClick();
  assert.deepEqual(r.got.filter((u) => u.t === "openChat"), [{ t: "openChat", convId: "new2" }]);
  // Still bounded: off the chats screen, or while importing, nothing.
  const x = await notifyChats("granted");
  x.w.emit({ t: "notifySetting", on: true });
  x.w.emit({ t: "historyProgress", phase: "importing", done: 0, total: 0, detail: null });
  x.w.emit(incoming("zz"));
  assert.equal(x.notify.shown.length, 0);
});

test("a_lock_clears_the_ask_timer_and_the_cooldown", async () => {
  const { env, w, r, notify } = await notifyChats("default", ["default"]);
  r.act({ t: "setNotify", on: true }); // request in flight, its 60 s timer set
  const askTimer = notify.timerList.find((tm) => tm.ms === 60_000);
  assert.ok(askTimer);
  await tick();
  notifyDialog(env).querySelector("button.cancel").click(); // cooldown starts
  w.emit({ t: "state", state: "pair" });
  assert.ok(askTimer.cleared, "the ask timer is cleared on lock");
  w.emit({ t: "state", state: "chats" });
  const fresh = env.renderers.at(-1);
  notify.answers.push("default");
  fresh.act({ t: "setNotify", on: true });
  assert.equal(notify.requests, 2, "no cooldown carried over the lock");
});

test("the_cooldown_tolerates_a_clock_jumping_back", async () => {
  const { env, r, notify } = await notifyChats("default", ["default", "default"]);
  let t = NOW;
  notify.now = () => t;
  r.act({ t: "setNotify", on: true });
  await tick();
  notifyDialog(env).querySelector("button.cancel").click();
  t -= 60_000; // the clock was set back
  r.act({ t: "setNotify", on: true });
  assert.equal(notify.requests, 2, "a negative age is no cooldown");
});

test("an_ignored_switch_on_reposts_the_setting", async () => {
  const { env, w, r, notify } = await notifyChats("default", ["default"]);
  w.emit({ t: "notifySetting", on: false });
  let pending;
  notify.request = () => { notify.requests++; return new Promise((res) => { pending = res; }); };
  const settings = () => r.got.filter((u) => u.t === "notifySetting");
  r.act({ t: "setNotify", on: true });
  const n = settings().length;
  r.act({ t: "setNotify", on: true }); // a request is in flight: ignored
  assert.deepEqual(settings().slice(n), [{ t: "notifySetting", on: false }]);
  pending("default");
  await tick();
  notifyDialog(env).querySelector("button.cancel").click();
  const m = settings().length;
  r.act({ t: "setNotify", on: true }); // cooling down: ignored
  assert.deepEqual(settings().slice(m), [{ t: "notifySetting", on: false }]);
  assert.equal(notify.requests, 1);
  // No setting reported yet (null): off.
  const x = await notifyChats("default");
  x.notify.request = () => new Promise(() => {});
  x.r.act({ t: "setNotify", on: true });
  x.r.act({ t: "setNotify", on: true });
  assert.deepEqual(x.r.got.filter((u) => u.t === "notifySetting"), [{ t: "notifySetting", on: false }]);
});

// ---- send actions (replies, mentions, reactions, edits, deletes) ----------------------------

const HA = "0123456789abcdef0123456789abcdef";
const HB = "fedcba9876543210fedcba9876543210";
const OBJ = "\uFFFC";
const gmsg = (id, over = {}) => ({ id, convId: "g:abc", sender: "a", ts: 1, body: "hi", outgoing: false, status: "received", attachments: [], senderName: "Ana", ...over });

/** Chats screen, group g:abc ("ok") open with messages a.1 and me.1 shown, direct chat c known. */
async function openGroup() {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "conversations", items: [group("ok"), { id: "c", kind: "direct", title: "Lena", lastTs: 2, unread: 0, autoKeep: false }] });
  r.act({ t: "openConversation", id: "g:abc" });
  const { senderName: _s, ...own } = gmsg("me.1", { outgoing: true, status: "sent", sender: "me" });
  w.emit({ t: "messages", convId: "g:abc", append: false, items: [gmsg("a.1"), own] });
  w.sent.length = 0;
  return { env, w, r };
}

const failedAnswer = (a, error) => ({ t: "actionFailed", action: a.t, convId: a.convId, msgId: a.msgId, error });

test("message_actions_are_forwarded_only_for_shown_messages_of_the_open_chat", async () => {
  const { w, r } = await openGroup();
  const acts = [
    { t: "react", convId: "g:abc", msgId: "a.1", emoji: "\u{1F44D}", remove: false },
    { t: "edit", convId: "g:abc", msgId: "me.1", text: "new" },
    { t: "delete", convId: "g:abc", msgId: "me.1" },
    { t: "retry", convId: "g:abc", msgId: "me.1" },
  ];
  for (const a of acts) r.act(a);
  assert.deepEqual(w.sent, acts);
  w.sent.length = 0;
  // A message never shown, or of another chat: not forwarded, answered "bad target".
  for (const a of [{ ...acts[0], msgId: "forged.1" }, { ...acts[2], convId: "c" }, { ...acts[1], msgId: "x.9" }]) {
    const n = r.got.length;
    r.act(a);
    assert.deepEqual(r.got.slice(n), [failedAnswer(a, "bad target")], JSON.stringify(a));
  }
  // Malformed: dropped by the parser.
  r.act({ ...acts[0], emoji: "\u2764" }); // not in the table (no U+FE0F)
  r.act({ ...acts[2], extra: 1 });
  assert.deepEqual(w.sent, []);
  // A removed message is no target any more: answered "bad target".
  w.emit({ t: "messageRemoved", convId: "g:abc", messageId: "a.1" });
  const before = r.got.length;
  r.act(acts[0]);
  assert.deepEqual(w.sent, []);
  assert.deepEqual(r.got.slice(before), [failedAnswer(acts[0], "bad target")]);
  // Another chat opened: the old chat's messages are no targets.
  r.act({ t: "openConversation", id: "c" });
  w.sent.length = 0;
  r.act({ ...acts[2], convId: "c" });
  r.act(acts[2]);
  assert.deepEqual(w.sent, []);
});

test("message_action_answers_reach_the_renderer_for_known_chats", async () => {
  const { w, r } = await openGroup();
  const done = { t: "actionDone", action: "delete", convId: "g:abc", msgId: "me.1", status: "queued" };
  const failed = { t: "actionFailed", action: "edit", convId: "g:abc", msgId: "me.1", error: "too old" };
  w.emit(done);
  w.emit(failed);
  assert.deepEqual(r.got.slice(-2), [done, failed]);
  const n = r.got.length;
  w.emit({ ...done, convId: "unknown" });
  w.emit({ ...failed, error: "protocol error: too old" });
  assert.equal(r.got.length, n);
});

test("message_actions_take_a_send_token", async () => {
  const { w, r } = await openGroup();
  const a = { t: "react", convId: "g:abc", msgId: "a.1", emoji: "\u{1F44D}", remove: false };
  for (let i = 0; i < S.SEND_BURST; i++) r.act(a);
  assert.equal(w.sent.length, S.SEND_BURST);
  const n = r.got.length;
  r.act(a);
  assert.equal(w.sent.length, S.SEND_BURST);
  assert.deepEqual(r.got.slice(n), [failedAnswer(a, "send failed")]);
});

test("members_only_for_the_open_group_once_per_open", async () => {
  const { w, r } = await openGroup();
  r.act({ t: "members", convId: "c" }); // not open, not a group
  r.act({ t: "members", convId: "g:abc", x: 1 });
  assert.deepEqual(w.sent, []);
  r.act({ t: "members", convId: "g:abc" });
  r.act({ t: "members", convId: "g:abc" });
  assert.deepEqual(w.sent, [{ t: "members", convId: "g:abc" }]);
  const answer = { t: "members", convId: "g:abc", items: [{ handle: HA, name: "Ana" }] };
  w.emit(answer);
  assert.deepEqual(r.got.at(-1), answer);
  // Unasked answers are dropped.
  const n = r.got.length;
  w.emit({ ...answer, items: [{ handle: HB, name: "Bo" }] });
  assert.equal(r.got.length, n);
  // One request per chat open (Task 4 review): a renderer cannot mint handles at will.
  r.act({ t: "members", convId: "g:abc" });
  assert.equal(w.sent.length, 1);
  r.act({ t: "openConversation", id: "g:abc" });
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  w.sent.length = 0;
  r.act({ t: "members", convId: "g:abc" });
  assert.deepEqual(w.sent, [{ t: "members", convId: "g:abc" }]);
  w.emit(answer);
  w.sent.length = 0;
  // A direct chat has no member list.
  r.act({ t: "openConversation", id: "c" });
  w.sent.length = 0;
  r.act({ t: "members", convId: "c" });
  assert.deepEqual(w.sent, []);
});

test("mentions_only_with_handles_the_shell_got_for_that_chat", async () => {
  const { w, r } = await openGroup();
  const text = `hi ${OBJ}`;
  const send = (member) => ({ t: "sendText", convId: "g:abc", text, mentions: [{ start: 3, length: 1, member }] });
  // No members answer yet: no handle is known.
  let n = r.got.length;
  r.act(send(HA));
  assert.deepEqual(w.sent, []);
  assert.deepEqual(r.got.slice(n), [{ t: "error", where: "send", code: "failed", message: "bad mention" }]);
  r.act({ t: "members", convId: "g:abc" });
  w.emit({ t: "members", convId: "g:abc", items: [{ handle: HA, name: "Ana" }] });
  w.sent.length = 0;
  r.act(send(HA));
  assert.deepEqual(w.sent, [send(HA)]);
  // A handle not handed out (forged) is refused.
  n = r.got.length;
  r.act(send(HB));
  assert.equal(w.sent.length, 1);
  assert.deepEqual(r.got.slice(n), [{ t: "error", where: "send", code: "failed", message: "bad mention" }]);
  // Edits too.
  const edit = { t: "edit", convId: "g:abc", msgId: "me.1", text, mentions: [{ start: 3, length: 1, member: HB }] };
  n = r.got.length;
  r.act(edit);
  assert.deepEqual(r.got.slice(n), [failedAnswer(edit, "bad mention")]);
  r.act({ ...edit, mentions: [{ start: 3, length: 1, member: HA }] });
  assert.deepEqual(w.sent.at(-1), { ...edit, mentions: [{ start: 3, length: 1, member: HA }] });
  // A new answer (the next open) replaces the chat's handles.
  r.act({ t: "openConversation", id: "g:abc" });
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  r.act({ t: "members", convId: "g:abc" });
  w.emit({ t: "members", convId: "g:abc", items: [{ handle: HB, name: "Bo" }] });
  w.sent.length = 0;
  r.act(send(HA));
  r.act(send(HB));
  assert.deepEqual(w.sent, [send(HB)]);
});

test("shell_forwards_styles_unchanged", async () => {
  const { w, r } = await openGroup();
  const styles = [{ start: 0, length: 2, style: "bold" }, { start: 1, length: 3, style: "spoiler" }];
  w.sent.length = 0;
  r.act({ t: "sendText", convId: "g:abc", text: "hi there", styles });
  assert.deepEqual(w.sent, [{ t: "sendText", convId: "g:abc", text: "hi there", styles }]);
  r.act({ t: "edit", convId: "g:abc", msgId: "me.1", text: "hi there", styles });
  assert.deepEqual(w.sent.at(-1), { t: "edit", convId: "g:abc", msgId: "me.1", text: "hi there", styles });
  const a = sendAct({ convId: "g:abc", caption: "hi there", styles });
  r.act(a);
  const { bytes: _b, ...fwd } = w.sent.at(-1);
  const { bytes: _a, ...want } = a;
  assert.deepEqual(fwd, want);
  // A malformed one never reaches the worker.
  const n = w.sent.length;
  r.act({ t: "sendText", convId: "g:abc", text: "hi", styles: [{ start: 0, length: 9, style: "bold" }] });
  r.act({ t: "edit", convId: "g:abc", msgId: "me.1", text: "hi", styles: [{ start: 0, length: 9, style: "bold" }] });
  assert.equal(w.sent.length, n);
});

test("a_reply_names_only_a_shown_message_of_that_chat", async () => {
  const { w, r } = await openGroup();
  r.act({ t: "sendText", convId: "g:abc", text: "yes", replyTo: "a.1" });
  assert.deepEqual(w.sent, [{ t: "sendText", convId: "g:abc", text: "yes", replyTo: "a.1" }]);
  const n = r.got.length;
  r.act({ t: "sendText", convId: "g:abc", text: "yes", replyTo: "forged.1" });
  assert.equal(w.sent.length, 1);
  assert.deepEqual(r.got.slice(n), [{ t: "error", where: "send", code: "failed", message: "bad reply target" }]);
});

test("attachment_replies_and_mentions_are_checked_for_their_chat_also_after_a_switch", async () => {
  const { w, r } = await openGroup();
  r.act({ t: "members", convId: "g:abc" });
  w.emit({ t: "members", convId: "g:abc", items: [{ handle: HA, name: "Ana" }] });
  // The send queue survives a chat switch: g:abc's targets and handles stay valid for it.
  r.act({ t: "openConversation", id: "c" });
  w.sent.length = 0;
  const a = sendAct({ convId: "g:abc", caption: `${OBJ} look`, replyTo: "a.1", mentions: [{ start: 0, length: 1, member: HA }] });
  r.act(a);
  assert.equal(w.sent.length, 1);
  const { bytes: _b, ...fwd } = w.sent[0];
  const { bytes: _a, ...want } = a;
  assert.deepEqual(fwd, want);
  w.emit({ t: "attachmentSendDone", convId: "g:abc", notSaved: false });
  for (const [over, error] of [
    [{ replyTo: "forged.1" }, "bad reply target"],
    [{ convId: "c", caption: "x", replyTo: "a.1", mentions: undefined }, "bad reply target"],
    [{ mentions: [{ start: 0, length: 1, member: HB }] }, "bad mention"],
    [{ convId: "c", replyTo: undefined }, "bad mention"],
  ]) {
    const b = sendAct({ ...a, bytes: Uint8Array.from([7, 7]).buffer, ...over });
    for (const k of Object.keys(b)) if (b[k] === undefined) delete b[k];
    const n = r.got.length;
    r.act(b);
    assert.ok(new Uint8Array(b.bytes).every((x) => x === 0), "wiped");
    assert.deepEqual(r.got.slice(n), [{ t: "attachmentSendFailed", convId: b.convId, error, notSaved: false }], JSON.stringify(over));
  }
  assert.equal(w.sent.length, 1);
});

test("members_requests_across_chats_are_at_most_one_per_window", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  const g = (i) => ({ ...group("ok"), id: `g:${i}`, title: `T${i}` });
  w.emit({ t: "conversations", items: [g(1), g(2), g(3)] });
  w.sent.length = 0;
  r.act({ t: "openConversation", id: "g:1" });
  r.act({ t: "members", convId: "g:1" });
  // Within the window: the next open group's request waits; a later one replaces it.
  r.act({ t: "openConversation", id: "g:2" });
  r.act({ t: "members", convId: "g:2" });
  r.act({ t: "openConversation", id: "g:3" });
  r.act({ t: "members", convId: "g:3" });
  const asked = () => w.sent.filter((c) => c.t === "members");
  assert.deepEqual(asked(), [{ t: "members", convId: "g:1" }]);
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  // Only the chat still open is asked for, once the window closed.
  assert.deepEqual(asked(), [{ t: "members", convId: "g:1" }, { t: "members", convId: "g:3" }]);
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  assert.equal(asked().length, 2);
});

test("a_failed_members_answer_keeps_the_chats_handles", async () => {
  const { w, r } = await openGroup();
  r.act({ t: "members", convId: "g:abc" });
  w.emit({ t: "members", convId: "g:abc", items: [{ handle: HA, name: "Ana" }] });
  r.act({ t: "openConversation", id: "g:abc" });
  await sleep(S.PICTURES_INTERVAL_MS + 30);
  r.act({ t: "members", convId: "g:abc" });
  w.emit({ t: "members", convId: "g:abc", failed: true });
  // The renderer learns of the failure (no items), and HA still names Ana.
  assert.deepEqual(r.got.at(-1), { t: "members", convId: "g:abc", failed: true });
  w.sent.length = 0;
  const send = { t: "sendText", convId: "g:abc", text: `hi ${OBJ}`, mentions: [{ start: 3, length: 1, member: HA }] };
  r.act(send);
  assert.deepEqual(w.sent, [send]);
});

test("a_reply_target_of_a_chat_out_of_the_last_16_is_stale", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  const d = (i) => ({ id: `c${i}`, kind: "direct", title: `C${i}`, lastTs: 1, unread: 0, autoKeep: false });
  const others = Array.from({ length: S.TARGET_CHATS }, (_, i) => d(i));
  w.emit({ t: "conversations", items: [group("ok"), ...others] });
  r.act({ t: "openConversation", id: "g:abc" });
  w.emit({ t: "messages", convId: "g:abc", append: false, items: [gmsg("a.1")] });
  // Still within the last 16: an attachment reply after a switch goes.
  r.act({ t: "openConversation", id: "c0" });
  w.emit({ t: "messages", convId: "c0", append: false, items: [{ ...gmsg("x.0"), convId: "c0", senderName: undefined }].map(({ senderName: _s, ...m }) => m) });
  w.sent.length = 0;
  r.act(sendAct({ convId: "g:abc", caption: "re", replyTo: "a.1" }));
  assert.equal(w.sent.length, 1);
  w.emit({ t: "attachmentSendDone", convId: "g:abc", notSaved: false });
  // Sixteen other chats shown since: g:abc's targets are gone.
  for (const c of others.slice(1)) {
    r.act({ t: "openConversation", id: c.id });
    const { senderName: _s, ...m } = gmsg(`x.${c.id}`, { convId: c.id });
    w.emit({ t: "messages", convId: c.id, append: false, items: [m] });
  }
  w.sent.length = 0;
  const a = sendAct({ convId: "g:abc", caption: "re", replyTo: "a.1" });
  const n = r.got.length;
  r.act(a);
  assert.deepEqual(w.sent, []);
  assert.deepEqual(r.got.slice(n), [{ t: "attachmentSendFailed", convId: "g:abc", error: "bad reply target", notSaved: false }]);
});

test("the_lock_button_forgets_reply_targets_and_handles_at_once", async () => {
  const { w, r } = await openGroup();
  r.act({ t: "members", convId: "g:abc" });
  w.emit({ t: "members", convId: "g:abc", items: [{ handle: HA, name: "Ana" }] });
  r.act({ t: "lock" });
  assert.deepEqual(w.sent.at(-1), { t: "lock" });
  // Before the worker reports the lock, nothing of the old targets is usable: the renderer
  // that held them is retired at once (fix round 3 ruling), so it is not even heard, and a
  // file it sends is zero-filled.
  w.sent.length = 0;
  const n = r.got.length;
  r.act({ t: "sendText", convId: "g:abc", text: `hi ${OBJ}`, mentions: [{ start: 3, length: 1, member: HA }] });
  r.act({ t: "sendText", convId: "g:abc", text: "yes", replyTo: "a.1" });
  const a = sendAct({ convId: "g:abc", caption: "re", replyTo: "a.1" });
  r.act(a);
  assert.ok(new Uint8Array(a.bytes).every((x) => x === 0), "wiped");
  assert.deepEqual(r.got.slice(n), []);
  assert.deepEqual(w.sent, []);
});

test("failed_action_flags_reach_the_renderer", async () => {
  const { w, r } = await openGroup();
  const { senderName: _s, ...own } = gmsg("me.1", { outgoing: true, status: "sent", sender: "me", edited: true, editFailed: true });
  w.emit({ t: "messages", convId: "g:abc", append: true, update: true, items: [own] });
  assert.equal(r.got.at(-1).items[0].editFailed, true);
  const { edited: _e, editFailed: _f, ...plain } = own;
  w.emit({ t: "messages", convId: "g:abc", append: true, update: true, items: [{ ...plain, body: "", deleted: true, deleteFailed: true }] });
  assert.equal(r.got.at(-1).items[0].deleteFailed, true);
});

test("lock_forgets_targets_and_handles", async () => {
  const { env, w, r } = await openGroup();
  r.act({ t: "members", convId: "g:abc" });
  w.emit({ t: "members", convId: "g:abc", items: [{ handle: HA, name: "Ana" }] });
  w.emit({ t: "unlinked" });
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "state", state: "chats" });
  const r2 = env.renderers.at(-1);
  assert.notEqual(r2, r, "a fresh renderer");
  w.emit({ t: "conversations", items: [group("ok")] });
  r2.act({ t: "openConversation", id: "g:abc" });
  w.sent.length = 0;
  r2.act({ t: "sendText", convId: "g:abc", text: `hi ${OBJ}`, mentions: [{ start: 3, length: 1, member: HA }] });
  r2.act({ t: "delete", convId: "g:abc", msgId: "me.1" });
  assert.deepEqual(w.sent, []);
});

test("shell_shows_loading_until_the_renderer_takes_over", async () => {
  // Before the renderer is mounted (lock, integrity check), the shell's own page says
  // "Loading..."; the renderer then shows it until the core is ready.
  let release;
  const env = fakeEnv({ integrity: () => new Promise((r) => { release = () => r({ version: 7, channel: "release", signer: SIG }); }) });
  const started = S.startShell(env);
  await sleep(0);
  const card = env.doc.body.querySelector(".shell-card.loading");
  assert.ok(card, "loading card");
  assert.equal(card.getAttribute("role"), "status");
  assert.equal(card.textContent, "Loading...");
  const bar = card.querySelector("[role=progressbar]");
  assert.ok(bar && !bar.hasAttribute("aria-valuenow"), "indeterminate");
  assert.equal(env.doc.getElementById(bar.getAttribute("aria-labelledby")).textContent, "Loading...");
  release();
  await started;
  assert.equal(env.doc.body.querySelector(".shell-card.loading"), null, "gone once the renderer is mounted");
  // A second tab or a refused integrity check replaces it with its own card.
  const other = fakeEnv({ lock: false });
  await S.startShell(other);
  assert.equal(other.doc.body.querySelector(".loading"), null);
});

test("worker_script_failure_reaches_the_renderer_as_a_core_error", async () => {
  // shell.ts calls the second spawnWorker callback on the worker's error and messageerror
  // events. Before a screen it is the fixed core-load error (shown in place of "Loading...");
  // after one, a fixed "coreFailed" for the renderer. On chats nothing is locked or wiped (on
  // the pair screen the worker is replaced: a_core_failure_on_the_pair_screen_...), and no
  // browser detail (file name, line, message) is passed on.
  assert.deepEqual(S.WORKER_LOAD_FAILED, { t: "error", where: "core", code: "failed", message: "could not load the core" });
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.fail();
  assert.deepEqual(r.got.at(-1), S.WORKER_LOAD_FAILED);
  w.emit({ t: "state", state: "chats" });
  w.fail();
  assert.deepEqual(r.got.at(-1), { t: "coreFailed" });
  assert.ok(!w.sent.some((c) => c.t === "lock"), "nothing locked");
  assert.ok(!r.got.some((u) => u.t === "wipe") && !r.destroyed, "nothing wiped");
  assert.equal(w.terminated, false);
  const { readFileSync } = await import("node:fs");
  const src = readFileSync(new URL("../src/shell.ts", import.meta.url), "utf8");
  assert.match(src, /w\.onerror = \(\) => onFail\(\);/);
  assert.match(src, /w\.onmessageerror = \(\) => onFail\(\);/);
  // The worker posts the fixed text only, never the exception's message.
  const wsrc = readFileSync(new URL("../src/worker.ts", import.meta.url), "utf8");
  assert.match(wsrc, /message: CORE_LOAD_FAILED_TEXT/);
  assert.doesNotMatch(wsrc, /e\.message|String\(e\)/);
});

test("a_worker_that_cannot_be_created_shows_the_core_load_error", async () => {
  const env = fakeEnv();
  env.spawnWorker = () => { throw new Error("SecurityError: blocked by policy at /worker.js"); };
  const h = await S.startShell(env);
  const [r] = env.renderers;
  assert.deepEqual(r.got.at(-1), S.WORKER_LOAD_FAILED);
  assert.equal(h.screen, null);
  // Renderer actions without a worker go nowhere (no throw).
  r.act({ t: "retryPair" });
});

test("a_core_that_never_starts_times_out_and_recovers_if_it_comes", async () => {
  const env = fakeEnv();
  env.coreStartTimeoutMs = 5;
  assert.equal(S.CORE_START_TIMEOUT_MS, 60_000);
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  await sleep(20);
  assert.deepEqual(r.got.filter((u) => u.t === "error"), [S.WORKER_LOAD_FAILED], "once");
  // The core arrives after all: the screen comes as usual.
  w.emit({ t: "state", state: "pair" });
  assert.deepEqual(screens(r), ["pair"]);
  // A core that starts in time gets no error.
  const ok = fakeEnv();
  ok.coreStartTimeoutMs = 20;
  await S.startShell(ok);
  ok.workers[0].emit({ t: "state", state: "pair" });
  await sleep(40);
  assert.equal(ok.renderers[0].got.filter((u) => u.t === "error").length, 0);
});


// ---- a lock that the worker cannot complete (Task 2 fix round 3) ----------------------
const lockedShown = (r) => r && screens(r).at(-1) === "pair" &&
  r.got.some((u) => u.t === "pairState" && u.state === "closed" && u.reason === "locked");

async function unlocked(env) {
  const h = await S.startShell(env);
  const [w] = env.workers;
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "state", state: "chats" });
  return { h, w, r: env.renderers.at(-1) };
}

test("a_lock_the_worker_never_answers_terminates_it_and_shows_locked", async () => {
  const env = fakeEnv();
  env.lockGraceMs = 5;
  const { h, w, r } = await unlocked(env);
  r.act({ t: "lock" });
  assert.deepEqual(w.sent.at(-1), { t: "lock" });
  assert.equal(w.terminated, false, "the worker gets its grace");
  await sleep(20);
  assert.equal(w.terminated, true, "silent: terminated (its vault session ends with it)");
  assert.equal(h.screen, "pair");
  assert.ok(r.got.some((u) => u.t === "wipe"), "the renderer that showed the chats is wiped");
  await sleep(0);
  assert.ok(r.destroyed);
  const fresh = env.renderers.at(-1);
  assert.notEqual(fresh, r);
  assert.ok(lockedShown(fresh), "the locked pair view");
  // A late event of the terminated worker is never heard.
  w.emit({ t: "state", state: "chats" });
  assert.equal(h.screen, "pair");
  // The next unlock starts a fresh worker (it pairs by itself).
  fresh.act({ t: "retryPair" });
  assert.equal(env.workers.length, 2);
  assert.ok(!w.sent.some((c) => c.t === "pair"), "nothing goes to the old worker");
  env.workers[1].emit({ t: "state", state: "pair" });
  env.workers[1].emit({ t: "state", state: "chats" });
  assert.equal(h.screen, "chats");
});

test("a_lock_that_is_answered_in_time_keeps_the_worker", async () => {
  const env = fakeEnv();
  env.lockGraceMs = 20;
  const { h, w, r } = await unlocked(env);
  r.act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "pairState", state: "closed", reason: "locked" });
  await sleep(40);
  assert.equal(w.terminated, false);
  assert.equal(env.workers.length, 1);
  assert.equal(h.screen, "pair");
});

test("a_lock_the_core_could_not_complete_terminates_the_worker", async () => {
  // The worker reports lockFailed (core lock() threw: the keys may still be in its memory):
  // terminated at once, the locked view shown, never forwarded to the renderer.
  const env = fakeEnv();
  env.lockGraceMs = 10_000;
  const { h, w, r } = await unlocked(env);
  r.act({ t: "lock" });
  w.emit({ t: "lockFailed" });
  assert.equal(w.terminated, true);
  assert.equal(h.screen, "pair");
  assert.ok(!r.got.some((u) => u.t === "lockFailed"));
  assert.ok(lockedShown(env.renderers.at(-1)));
});

test("lock_after_core_failure_terminates_at_once", async () => {
  const env = fakeEnv();
  env.lockGraceMs = 10_000;
  const { h, w, r } = await unlocked(env);
  w.fail();
  assert.deepEqual(r.got.at(-1), { t: "coreFailed" });
  r.act({ t: "lock" });
  assert.equal(w.terminated, true, "no grace for a core that failed");
  assert.equal(h.screen, "pair");
  assert.ok(lockedShown(env.renderers.at(-1)));
  // The fresh worker starts with a clean record: its lock gets the grace again.
  env.renderers.at(-1).act({ t: "retryPair" });
  const w2 = env.workers[1];
  w2.emit({ t: "state", state: "pair" });
  w2.emit({ t: "state", state: "chats" });
  env.renderers.at(-1).act({ t: "lock" });
  assert.equal(w2.terminated, false);
});

test("an_unlink_whose_lock_hangs_is_terminated_after_the_grace", async () => {
  const env = fakeEnv();
  env.lockGraceMs = 5;
  const { h, w } = await unlocked(env);
  w.emit({ t: "unlinked" });
  await sleep(20);
  assert.equal(w.terminated, true);
  assert.equal(h.screen, "pair");
  const fresh = env.renderers.at(-1);
  assert.ok(lockedShown(fresh));
  assert.ok(fresh.got.some((u) => u.t === "notice" && u.notice === "unlinked"), "the unlink is still explained");
});

// ---- the screen clears at once; "locked" only once the keys are gone (round 3 ruling) ----
/** The renderer that showed the session is wiped and hidden now; a fresh one shows nothing yet. */
function clearedNow(env, r) {
  assert.ok(r.got.some((u) => u.t === "wipe"), "wiped at once");
  assert.equal(r.hidden, true, "hidden at once");
  const fresh = env.renderers.at(-1);
  assert.notEqual(fresh, r, "a fresh renderer");
  assert.equal(screens(fresh).length, 0, "no screen yet: it shows its neutral Loading...");
  assert.ok(!fresh.got.some((u) => u.t === "pairState" || u.t === "conversations" || u.t === "messages"));
  assert.deepEqual(fresh.got.filter((u) => u.t === "theme"), [{ t: "theme", mode: "dark" }], "no account setting");
  return fresh;
}

function confirmLocked(env, w, fresh) {
  const n = env.renderers.length;
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "pairState", state: "closed", reason: "locked" });
  assert.equal(env.renderers.length, n, "no second remount");
  assert.deepEqual(screens(fresh), ["pair"]);
  assert.ok(lockedShown(fresh), "the locked view only after the core confirmed");
}

test("lock_clears_screen_before_lock_completes", async () => {
  const env = fakeEnv();
  env.lockGraceMs = 10_000;
  const { h, w, r } = await unlocked(env);
  r.act({ t: "lock" });
  assert.deepEqual(w.sent.at(-1), { t: "lock" });
  const fresh = clearedNow(env, r);
  assert.notEqual(h.screen, "chats");
  // Nothing the cleared renderer or the fresh one asks reaches the worker as the session's.
  const sent = w.sent.length;
  fresh.act({ t: "openConversation", id: "c" });
  assert.equal(w.sent.length, sent);
  confirmLocked(env, w, fresh);
  assert.equal(w.terminated, false);
});

test("unlinked_clears_screen_before_lock_completes", async () => {
  const env = fakeEnv();
  env.lockGraceMs = 10_000;
  const { w, r } = await unlocked(env);
  w.emit({ t: "unlinked" });
  const fresh = clearedNow(env, r);
  confirmLocked(env, w, fresh);
  assert.ok(fresh.got.some((u) => u.t === "notice" && u.notice === "unlinked"));
});

test("reset_clears_screen_before_lock_completes", async () => {
  const env = fakeEnv();
  env.lockGraceMs = 10_000;
  const { w, r } = await unlocked(env);
  w.emit({ t: "reset", ok: true });
  const fresh = clearedNow(env, r);
  confirmLocked(env, w, fresh);
  assert.ok(fresh.got.some((u) => u.t === "notice" && u.notice === "reset"));
});

// ---- Task 2 fix round 4 ------------------------------------------------------------------
/** Everything a renderer got beyond the shell's own mount posts (release, theme, refusal). */
const beyondMount = (r) => r.got.filter((u) => u.t !== "layout" && u.t !== "release" && u.t !== "theme" && u.t !== "buildRefused");

test("no_session_data_reaches_a_renderer_before_a_screen", async () => {
  // (a) A lock is pending (no screen): the worker's late session events (sent before it
  // handled the lock) never reach the fresh renderer, not even into its memory.
  const env = fakeEnv();
  env.lockGraceMs = 10_000;
  const { w, r } = await unlocked(env);
  w.emit({ t: "conversations", items: [{ id: "aci:1", kind: "direct", title: "Lena", lastTs: 5, unread: 2, autoKeep: false }] });
  r.act({ t: "lock" });
  const fresh = env.renderers.at(-1);
  assert.notEqual(fresh, r);
  const late = [
    { t: "conversations", items: [{ id: "aci:2", kind: "direct", title: "Secret", lastTs: 5, unread: 0, autoKeep: false }], complete: true },
    { t: "messages", convId: "aci:1", items: [], append: true, first: true },
    { t: "historyProgress", phase: "waiting", done: 0, total: 3600000, detail: null },
    { t: "historyAction", action: "skip", ok: true },
    { t: "historyHalted" },
    { t: "connection", state: "online" },
    { t: "error", where: "send", code: "failed", message: "the title of a chat" },
    { t: "error", where: "core", code: "failed", message: "x" },
    { t: "identityChanged", convId: "aci:1" },
    { t: "messageRemoved", convId: "aci:1", messageId: "m" },
    { t: "keepCapReached" },
    { t: "mediaBacklog", status: "ready", days: [{ daysBack: 1, count: 2, bytes: 300 }], remainingCapBytes: 1000, maxDays: 1 },
    { t: "mediaBackfill", done: 1, total: 2 },
    { t: "mediaLoadDone", kept: 1, failed: 0 },
    { t: "linkStatus", status: "waiting" },
    { t: "retryDone", convId: "aci:1", messageId: "m" },
    { t: "incoming", convId: "aci:1" },
    { t: "themeSetting", setting: "light" },
    { t: "notifySetting", on: true },
  ];
  for (const e of late) w.emit(e);
  const bytes = new Uint8Array([7, 7, 7]).buffer;
  w.emit({ t: "attachment", msgId: "m", index: 0, contentType: "image/png", bytes, purpose: "view" });
  assert.deepEqual(beyondMount(fresh), [], "nothing of the account");
  assert.deepEqual([...new Uint8Array(bytes)], [0, 0, 0], "dropped bytes are zero-filled");
  assert.equal(themeOf(env), "dark");
  // The worker's confirmation still shows the locked view.
  confirmLocked(env, w, fresh);
});

test("before_the_first_screen_only_a_core_load_error_passes", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "conversations", items: [], complete: true });
  w.emit({ t: "connection", state: "connecting" });
  w.emit({ t: "error", where: "send", code: "failed", message: "x" });
  assert.deepEqual(beyondMount(r), []);
  w.emit({ t: "error", where: "core", code: "failed", message: "could not load the core" });
  assert.deepEqual(beyondMount(r), [{ t: "error", where: "core", code: "failed", message: "could not load the core" }]);
});

const closedFailed = (r) => r.got.some((u) => u.t === "pairState" && u.state === "closed" && u.reason === "failed");

test("a_core_failure_on_the_pair_screen_replaces_the_worker_on_retry", async () => {
  // (b) A trapped core (its error event) on the pair screen: terminated, the closed view offers
  // "Connect again", and that starts a fresh worker instead of retrying the poisoned one.
  const env = fakeEnv();
  const h = await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "pairState", state: "closed", reason: "failed" });
  w.fail();
  assert.equal(w.terminated, true);
  assert.deepEqual(r.got.at(-1), { t: "coreFailed" });
  r.act({ t: "retryPair" });
  assert.equal(env.workers.length, 2, "a fresh worker");
  assert.ok(!w.sent.some((c) => c.t === "pair"), "nothing to the poisoned one");
  // Also while pairing was still running (no closed view yet): a retry is possible.
  const w2 = env.workers[1];
  w2.emit({ t: "state", state: "pair" });
  w2.emit({ t: "pairState", state: "pairing" });
  w2.fail();
  assert.equal(w2.terminated, true);
  assert.ok(closedFailed(r));
  r.act({ t: "retryPair" });
  assert.equal(env.workers.length, 3);
  assert.equal(h.screen, "pair");
});

test("a_retry_whose_worker_cannot_start_can_be_retried", async () => {
  // (c) After a terminated worker, a retry whose spawn throws shows the core error and the
  // closed view again; the next retry tries once more.
  const env = fakeEnv();
  env.lockGraceMs = 5;
  const { h, r } = await unlocked(env);
  r.act({ t: "lock" });
  await sleep(20);
  const fresh = env.renderers.at(-1);
  assert.ok(lockedShown(fresh));
  const spawn = env.spawnWorker;
  let tries = 0;
  env.spawnWorker = () => { tries++; throw new Error("blocked"); };
  fresh.got.length = 0;
  fresh.act({ t: "retryPair" });
  assert.equal(tries, 1);
  assert.ok(fresh.got.some((u) => u.t === "coreFailed"), "the core error");
  assert.ok(closedFailed(fresh), "Connect again is offered");
  fresh.act({ t: "retryPair" });
  assert.equal(tries, 2, "retried");
  env.spawnWorker = spawn;
  fresh.act({ t: "retryPair" });
  const w2 = env.workers.at(-1);
  w2.emit({ t: "state", state: "pair" });
  w2.emit({ t: "state", state: "chats" });
  assert.equal(h.screen, "chats");
});

test("a_retried_worker_that_never_starts_can_be_retried", async () => {
  const env = fakeEnv();
  env.lockGraceMs = 5;
  env.coreStartTimeoutMs = 10;
  const { r } = await unlocked(env);
  r.act({ t: "lock" });
  await sleep(20);
  const fresh = env.renderers.at(-1);
  fresh.got.length = 0;
  fresh.act({ t: "retryPair" });
  const w2 = env.workers.at(-1);
  await sleep(30);
  assert.equal(w2.terminated, true, "a silent worker is replaced");
  assert.ok(closedFailed(fresh));
  fresh.act({ t: "retryPair" });
  assert.notEqual(env.workers.at(-1), w2);
});

test("a_lock_that_terminates_a_running_reset_says_it_may_have_failed", async () => {
  // (d) The reset was sent and not answered when forceLock terminated the worker: the
  // vault-side reset may be partial, so the pair view says resetFailed (fixed text).
  const env = fakeEnv();
  env.lockGraceMs = 5;
  const { w, r } = await unlocked(env);
  r.act({ t: "resetData" });
  const d = resetDialog(env);
  typeInto(env, d.querySelector("input"), "RESET");
  click(env, d.querySelector("button.danger"));
  assert.deepEqual(w.sent.at(-1), { t: "resetData", confirm: "RESET" });
  r.act({ t: "lock" });
  await sleep(20);
  assert.equal(w.terminated, true);
  const fresh = env.renderers.at(-1);
  assert.ok(lockedShown(fresh));
  assert.deepEqual(fresh.got.filter((u) => u.t === "notice"), [{ t: "notice", notice: "resetFailed" }]);
  // A later session's lock says nothing of it.
  fresh.act({ t: "retryPair" });
  const w2 = env.workers.at(-1);
  w2.emit({ t: "state", state: "pair" });
  w2.emit({ t: "state", state: "chats" });
  const r2 = env.renderers.at(-1);
  r2.act({ t: "lock" });
  await sleep(20);
  assert.deepEqual(env.renderers.at(-1).got.filter((u) => u.t === "notice"), []);
});

test("a_reset_answered_before_the_terminate_keeps_its_own_notice", async () => {
  const env = fakeEnv();
  env.lockGraceMs = 5;
  const { w, r } = await unlocked(env);
  r.act({ t: "resetData" });
  const d = resetDialog(env);
  typeInto(env, d.querySelector("input"), "RESET");
  click(env, d.querySelector("button.danger"));
  w.emit({ t: "reset", ok: true });
  await sleep(20);
  assert.equal(w.terminated, true);
  assert.deepEqual(env.renderers.at(-1).got.filter((u) => u.t === "notice"), [{ t: "notice", notice: "reset" }]);
});

test("a_worker_initiated_lock_gets_the_same_grace", async () => {
  // (e) The worker drops its client by itself (a protocol error while pairing): "locking"
  // clears the screen at once and a lock() that hangs is terminated after the grace.
  const env = fakeEnv();
  env.lockGraceMs = 5;
  const { h, w, r } = await unlocked(env);
  w.emit({ t: "locking" });
  clearedNow(env, r);
  assert.equal(h.screen, null);
  await sleep(20);
  assert.equal(w.terminated, true);
  assert.ok(lockedShown(env.renderers.at(-1)));
  assert.ok(!r.got.some((u) => u.t === "locking"));
  // On the pair screen it changes nothing.
  const env2 = fakeEnv();
  env2.lockGraceMs = 5;
  await S.startShell(env2);
  env2.workers[0].emit({ t: "state", state: "pair" });
  env2.workers[0].emit({ t: "locking" });
  await sleep(20);
  assert.equal(env2.workers[0].terminated, false);
  assert.equal(env2.renderers.length, 1);
});

// ---- startup-speed Task 3: pending outgoing texts ------------------------------------------
const TK = (n) => n.toString(16).padStart(32, "0");

async function textChat() {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "conversations", items: [
    { id: "c", kind: "direct", title: "c", lastTs: 1, unread: 0, autoKeep: false },
    { id: "d", kind: "direct", title: "d", lastTs: 1, unread: 0, autoKeep: false },
    group("not-member"),
  ] });
  r.act({ t: "openConversation", id: "c" });
  w.sent.length = 0;
  return { env, w, r, texts: () => w.sent.filter((c) => c.t === "sendText") };
}
const answers = (r) => r.got.filter((u) => u.t === "textSendDone" || u.t === "textSendFailed" || (u.t === "error" && u.where === "send"));

test("send_text_token_goes_to_the_worker_and_only_its_answer_comes_back", async () => {
  const { w, r, texts } = await textChat();
  r.act({ t: "sendText", convId: "c", text: "hi", token: TK(1) });
  assert.deepEqual(texts(), [{ t: "sendText", convId: "c", text: "hi", token: TK(1) }]);
  // An answer for a token the shell did not forward, or for another chat, is dropped.
  w.emit({ t: "textSendDone", convId: "c", token: TK(2) });
  w.emit({ t: "textSendDone", convId: "d", token: TK(1) });
  assert.deepEqual(answers(r), []);
  w.emit({ t: "textSendDone", convId: "c", token: TK(1) });
  w.emit({ t: "textSendDone", convId: "c", token: TK(1) });
  w.emit({ t: "textSendFailed", convId: "c", token: TK(1), code: "failed", message: "send failed" });
  assert.deepEqual(answers(r), [{ t: "textSendDone", convId: "c", token: TK(1) }], "once");
  // A token already in flight is not forwarded twice.
  r.act({ t: "sendText", convId: "c", text: "a", token: TK(3) });
  r.act({ t: "sendText", convId: "c", text: "b", token: TK(3) });
  assert.equal(texts().filter((c) => c.token === TK(3)).length, 1);
  w.emit({ t: "textSendFailed", convId: "c", token: TK(3), code: "failed", message: "network error" });
  assert.deepEqual(answers(r).at(-1), { t: "textSendFailed", convId: "c", token: TK(3), code: "failed", message: "network error" });
});

test("a_send_the_shell_drops_is_answered_for_its_token", async () => {
  const { w, r, texts } = await textChat();
  for (let i = 0; i < 6; i++) r.act({ t: "sendText", convId: "c", text: "m", token: TK(10 + i) });
  assert.equal(texts().length, 5);
  assert.deepEqual(answers(r), [{ t: "textSendFailed", convId: "c", token: TK(15), code: "failed", message: "sending too fast, message dropped" }],
    "the bubble's own answer, no separate error note");
  r.got.length = 0;
  w.sent.length = 0;
  // A chat that is not open (the renderer switched meanwhile), a bad reply, a group that may not send.
  r.act({ t: "sendText", convId: "d", text: "x", token: TK(20) });
  r.act({ t: "sendText", convId: "c", text: "x", replyTo: "forged.1", token: TK(21) });
  r.act({ t: "openConversation", id: "g:abc" });
  r.act({ t: "sendText", convId: "g:abc", text: "x", token: TK(22) });
  assert.deepEqual(texts(), []);
  assert.deepEqual(answers(r), [
    { t: "textSendFailed", convId: "d", token: TK(20), code: "failed", message: "send failed" },
    { t: "textSendFailed", convId: "c", token: TK(21), code: "failed", message: "bad reply target" },
    { t: "textSendFailed", convId: "g:abc", token: TK(22), code: "not-member", message: "" },
  ]);
  // An unknown chat gets no answer (nothing of it is echoed).
  r.act({ t: "sendText", convId: "attacker", text: "x", token: TK(23) });
  assert.equal(answers(r).length, 3);
});

test("text_tokens_in_flight_are_bounded_and_forgotten_with_the_renderer", async () => {
  const { LIMITS } = await import("../build/protocol.js");
  const { env, w, r, texts } = await textChat();
  for (let i = 0; i < LIMITS.pendingTexts + 1; i++) {
    env.clock += 1000;
    r.act({ t: "sendText", convId: "c", text: "m", token: TK(100 + i) });
  }
  assert.equal(texts().length, LIMITS.pendingTexts);
  assert.deepEqual(answers(r).at(-1), { t: "textSendFailed", convId: "c", token: TK(100 + LIMITS.pendingTexts), code: "failed",
    message: "sending too fast, message dropped" });
  // A lock replaces the renderer: a late answer reaches nobody.
  r.act({ t: "lock" });
  w.emit({ t: "textSendDone", convId: "c", token: TK(100) });
  assert.equal(env.renderers.at(-1).got.some((u) => u.t === "textSendDone"), false);
  assert.equal(r.got.some((u) => u.t === "textSendDone"), false);
});

test("a_stored_record_in_an_answer_becomes_a_shown_message_and_a_direct_failed_text_can_be_retried", async () => {
  const { w, r } = await textChat();
  r.act({ t: "sendText", convId: "c", text: "hi", token: TK(1) });
  const rec = { id: "me.7", convId: "c", sender: "me", ts: 7, body: "hi", outgoing: true, status: "failed", attachments: [] };
  w.emit({ t: "textSendFailed", convId: "c", token: TK(1), code: "failed", message: "network error", record: rec });
  assert.deepEqual(r.got.at(-1), { t: "textSendFailed", convId: "c", token: TK(1), code: "failed", message: "network error", record: rec });
  w.sent.length = 0;
  r.act({ t: "retryGroupSend", convId: "c", messageId: "me.7" });
  r.act({ t: "removeFailedMessage", convId: "c", messageId: "me.7" });
  assert.deepEqual(w.sent, [{ t: "retryGroupSend", convId: "c", messageId: "me.7" }, { t: "removeFailedMessage", convId: "c", messageId: "me.7" }]);
  // A message never shown is not.
  w.sent.length = 0;
  r.act({ t: "retryGroupSend", convId: "c", messageId: "me.8" });
  assert.deepEqual(w.sent, []);
});

// ---- Task 4: what notifications show (facts 6.13) ------------------------------------------

const FIXED = { title: "Signal", body: "New Message" };
const withText = (convId, msgId, title, body) => ({ t: "incoming", convId, msgId, title, body });

test("default_is_no_name_or_content", async () => {
  const { w, notify } = await notifyChats("granted");
  w.emit({ t: "notifySetting", on: true });
  // No content setting reported, or "count": the fixed text, whatever the worker sends.
  w.emit(withText("a", "a.1", "Bob", "secret"));
  assert.deepEqual(notify.shown[0].text, FIXED);
  notify.fire(5000);
  w.emit({ t: "notifyContent", content: "count" });
  w.emit(withText("a", "a.2", "Bob", "secret"));
  notify.fire(5000);
  assert.ok(notify.shown.every((x) => x.text.title === "Signal" && x.text.body === "New Message"));
});

test("name_only_shows_sender_and_group", async () => {
  const { w, notify } = await notifyChats("granted");
  w.emit({ t: "notifySetting", on: true });
  w.emit({ t: "notifyContent", content: "name" });
  w.emit(withText("a", "a.1", "Bob in Team", "the body is not allowed"));
  assert.deepEqual(notify.shown[0].text, { title: "Bob in Team", body: "New Message" }, "the setting's fixed body");
  notify.fire(5000);
  w.emit({ t: "incoming", convId: "a", msgId: "a.2" }); // no text from the core: fixed
  assert.deepEqual(notify.shown.at(-1).text, FIXED);
});

test("name_and_content_shows_text_per_desktop_rules", async () => {
  const { w, r, notify } = await notifyChats("granted");
  w.emit({ t: "notifySetting", on: true });
  w.emit({ t: "notifyContent", content: "message" });
  assert.deepEqual(r.got.filter((u) => u.t === "notifyContent"), [{ t: "notifyContent", content: "message" }]);
  w.emit(withText("a", "a.1", "Bob", "hi @Kai"));
  assert.deepEqual(notify.shown[0].text, { title: "Bob", body: "hi @Kai" });
  assert.ok(!r.got.some((u) => JSON.stringify(u).includes("hi @Kai")), "the text never reaches the renderer");
  // A message deleted for everyone, or removed, takes its notification back.
  w.emit({ t: "messages", convId: "a", append: true, update: true,
    items: [{ id: "a.1", convId: "a", sender: "s", ts: NOW, body: "", outgoing: false, status: "received", attachments: [], deleted: true }] });
  assert.ok(notify.shown[0].closed, "deleted: closed");
  notify.fire(5000);
  w.emit(withText("a", "a.2", "Bob", "two"));
  w.emit({ t: "messageRemoved", convId: "a", messageId: "a.2" });
  assert.ok(notify.shown.at(-1).closed, "removed: closed");
});

test("set_notify_content_goes_to_the_worker_on_chats_only", async () => {
  const { env, w, r } = await notifyChats("granted");
  r.act({ t: "setNotifyContent", content: "message" });
  r.act({ t: "setNotifyContent", content: "everything" }); // invalid: dropped
  r.act({ t: "setNotifyContent", content: "name", title: "x" }); // invalid: dropped
  assert.deepEqual(w.sent.filter((c) => c.t === "setNotifyContent"), [{ t: "setNotifyContent", content: "message" }]);
  w.emit({ t: "state", state: "pair" });
  const fresh = env.renderers.at(-1);
  fresh.act({ t: "setNotifyContent", content: "name" });
  assert.equal(w.sent.filter((c) => c.t === "setNotifyContent").length, 1, "not off the chats screen");
});

test("setting_persists_in_vault_and_clears_on_lock", async () => {
  const notify = fakeNotify("granted");
  const env = fakeEnv({ notify });
  await S.startShell(env);
  const [w] = env.workers;
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "notifyContent", content: "message" }); // locked: ignored
  w.emit({ t: "state", state: "link" });
  w.emit({ t: "notifyContent", content: "message" });
  assert.deepEqual(env.renderers.at(-1).got.filter((u) => u.t === "notifyContent"), [], "not on the link screen");
  w.emit({ t: "state", state: "chats" });
  const r = env.renderers.at(-1);
  assert.deepEqual(r.got.filter((u) => u.t === "notifyContent"), [{ t: "notifyContent", content: "message" }], "told once on chats");
  w.emit(convs("a"));
  w.emit({ t: "notifySetting", on: true });
  w.emit(withText("a", "a.1", "Bob", "first"));
  w.emit(withText("a", "a.2", "Bob", "pending secret"));
  // Lock: the shown one closes, the pending text is gone, the setting is forgotten.
  w.emit({ t: "state", state: "pair" });
  assert.ok(notify.shown[0].closed);
  notify.fire(5000);
  assert.equal(notify.shown.length, 1);
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("a"));
  w.emit({ t: "notifySetting", on: true });
  w.emit(withText("a", "a.3", "Bob", "next session"));
  assert.deepEqual(notify.shown.at(-1).text, FIXED, "the next session starts at the default until told");
});

test("a_stricter_setting_applies_to_pending_and_shown_notifications", async () => {
  const { w, notify } = await notifyChats("granted");
  w.emit({ t: "notifySetting", on: true });
  w.emit({ t: "notifyContent", content: "message" });
  w.emit(withText("a", "a.1", "Bob", "first secret"));
  w.emit(withText("a", "a.2", "Bob", "pending secret")); // waits for the window
  w.emit({ t: "notifyContent", content: "count" });
  assert.ok(notify.shown[0].closed, "the shown content notification closes on count");
  notify.fire(5000);
  assert.deepEqual(notify.shown.at(-1).text, FIXED, "the pending one shows the fixed text");
  assert.ok(notify.shown.every((x) => !x.text.body.includes("pending secret")));
  // "message" to "name": the shown one closes (it showed a body), a pending one keeps the title only.
  notify.fire(5000);
  w.emit({ t: "notifyContent", content: "message" });
  w.emit(withText("a", "a.3", "Bob", "third"));
  w.emit(withText("a", "a.4", "Bob", "fourth secret"));
  w.emit({ t: "notifyContent", content: "name" });
  assert.ok(notify.shown.at(-1).closed);
  notify.fire(5000);
  assert.deepEqual(notify.shown.at(-1).text, { title: "Bob", body: "New Message" });
});

// ---- Task 5: emoji recents and skin tone (facts 6.14) --------------------------------------

test("recents_persist_in_vault", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const prefs = { t: "emojiPrefs", skinTone: 2, recents: ["\u{1F525}"] };
  w.emit({ t: "state", state: "pair" });
  w.emit(prefs); // locked: ignored
  w.emit({ t: "state", state: "link" });
  w.emit(prefs);
  assert.deepEqual(env.renderers.at(-1).got.filter((u) => u.t === "emojiPrefs"), [], "not on the link screen");
  w.emit({ t: "state", state: "chats" });
  const r = env.renderers.at(-1);
  assert.deepEqual(r.got.filter((u) => u.t === "emojiPrefs"), [prefs], "told once on chats");
  // The renderer's uses and tone go to the worker, strictly, on chats only.
  r.act({ t: "useEmoji", emoji: "\u{1F44D}\u{1F3FD}" });
  r.act({ t: "useEmoji", emoji: "lol" }); // not an emoji: dropped
  r.act({ t: "setSkinTone", tone: 4 });
  r.act({ t: "setSkinTone", tone: 7 }); // dropped
  assert.deepEqual(w.sent.filter((c) => c.t === "useEmoji" || c.t === "setSkinTone"),
    [{ t: "useEmoji", emoji: "\u{1F44D}\u{1F3FD}" }, { t: "setSkinTone", tone: 4 }]);
  const next = { t: "emojiPrefs", skinTone: 4, recents: ["\u{1F44D}", "\u{1F525}"] };
  w.emit(next);
  assert.deepEqual(r.got.filter((u) => u.t === "emojiPrefs").at(-1), next);
  // Lock: forgotten; the next chats screen hears only what the worker reports then.
  w.emit({ t: "state", state: "pair" });
  const locked = env.renderers.at(-1);
  locked.act({ t: "useEmoji", emoji: "\u{1F44D}" });
  assert.equal(w.sent.filter((c) => c.t === "useEmoji").length, 1, "not off the chats screen");
  w.emit({ t: "state", state: "chats" });
  assert.deepEqual(env.renderers.at(-1).got.filter((u) => u.t === "emojiPrefs"), [], "nothing stale after a lock");
});

// ---- saving one attachment at a time (owner ruling 2026-12-22) ---------------------------------

const saveNote = (env) => env.doc.querySelector("[role=alertdialog][aria-labelledby=save-note-text]");
const bytesOf = (index, n) => ({ t: "attachment", msgId: "m1", index, contentType: "image/png",
  bytes: Uint8Array.from({ length: n }, (_, i) => i + 1).buffer, purpose: "save" });

test("a_save_all_request_is_rejected", async () => {
  const { env, w, r } = await chatWithAttachments("a.png", "b.png");
  r.act({ t: "saveMessage", msgId: "m1" });
  assert.deepEqual(w.sent, [], "nothing fetched");
  assert.ok(env.doc.querySelector(".overlay") === null, "no dialog, no notice");
  assert.equal(r.inert, false);
  // Nor does it get in the way of a per-attachment save.
  r.act({ t: "saveAttachment", msgId: "m1", index: 1 });
  assert.deepEqual(w.sent, [{ t: "openAttachment", msgId: "m1", index: 1, purpose: "save" }]);
});

test("each_attachment_of_a_message_saves_on_its_own", async (t) => {
  const { env, w, r } = await chatWithAttachments("a.png", "b.pdf", "c.bin");
  t.mock.timers.enable({ apis: ["setTimeout"] });
  for (const index of [2, 0]) {
    r.act({ t: "saveAttachment", msgId: "m1", index });
    w.emit(bytesOf(index, index + 1));
    t.mock.timers.tick(S.LINK_OPEN_DELAY_MS);
    click(env, saveDialog(env).querySelector("button.save"));
  }
  assert.deepEqual(w.sent.map((c) => c.index), [2, 0], "only what was asked for is fetched");
  assert.deepEqual(env.clicks.map((c) => c.download), ["c.bin", "a.png"]);
  assert.ok(!r.got.some((u) => u.t === "attachment"), "no bytes reach the renderer");
  // 1 ms before the first URL's own expiry (its click was LINK_OPEN_DELAY_MS before the second).
  t.mock.timers.tick(S.SAVE_REVOKE_MS - S.LINK_OPEN_DELAY_MS - 1);
  assert.deepEqual(env.revoked, []);
  // The URLs go at once on a lock, and their timers do not revoke them again.
  w.emit({ t: "state", state: "pair" });
  assert.deepEqual(env.revoked, ["blob:shell/1", "blob:shell/2"]);
  t.mock.timers.tick(S.SAVE_REVOKE_MS);
  assert.equal(env.revoked.length, 2);
});

test("sent_attachment_can_be_saved", async () => {
  // Our own sent attachment (kept or not: the core opens the kept copy or our CDN pointer).
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  r.act({ t: "openConversation", id: "c" });
  const mine = { ...msgWith("m1", "c", att(0, "mine.png")), sender: "me", outgoing: true, status: "sent", notKept: "full" };
  w.emit({ t: "messages", convId: "c", items: [mine], append: false });
  w.sent.length = 0;
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  assert.deepEqual(w.sent, [{ t: "openAttachment", msgId: "m1", index: 0, purpose: "save" }]);
  w.emit(bytesOf(0, 3));
  await sleep(S.LINK_OPEN_DELAY_MS + 50);
  click(env, saveDialog(env).querySelector("button.save"));
  assert.deepEqual(env.clicks.map((c) => c.download), ["mine.png"]);
});

test("view_once_and_deleted_cannot_be_saved", async () => {
  const { env, w, r } = await chatWithAttachments("a.png", "b.png");
  // Deleted for everyone (or a view-once message: the core keeps no pointers): no attachments.
  w.emit({ t: "messages", convId: "c", items: [{ ...msgWith("m1", "c"), deleted: true }], append: true, update: true });
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  // Expired or removed: no longer addressable.
  w.emit({ t: "messages", convId: "c", items: [msgWith("m2", "c", att(0, "x.png"))], append: true });
  w.emit({ t: "messageRemoved", convId: "c", messageId: "m2" });
  r.act({ t: "saveAttachment", msgId: "m2", index: 0 });
  assert.deepEqual(w.sent, []);
  assert.ok(env.doc.querySelector("[role=dialog]") === null);
});

test("renderer_cannot_trigger_save_without_shell_confirm", async () => {
  const { env, w, r } = await chatWithAttachments("a.png", "b.png");
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  w.emit(bytesOf(0, 2));
  const dlg = saveDialog(env);
  assert.ok(dlg);
  await sleep(S.LINK_OPEN_DELAY_MS + 50);
  // Nothing the renderer can post saves: only the shell's own button does.
  for (const a of [{ t: "saveAttachment", msgId: "m1", index: 1 }, { t: "saveAttachment", msgId: "m1", index: 0 }, { t: "confirmSas" },
    { t: "openLink", url: "https://example.org/" }]) r.act(a);
  assert.equal(env.clicks.length, 0);
  assert.equal(env.blobs.length, 0);
  assert.equal(env.doc.querySelectorAll("[role=dialog]").length, 1, "no dialog swapped under the user");
  click(env, dlg.querySelector("button.save"));
  assert.equal(env.clicks.length, 1, "the shell's click saves");
  // A forged purpose from the renderer is ignored (an open is always for display).
  const shown = await chatWithAttachments("a.png");
  shown.r.act({ t: "openAttachment", msgId: "m1", index: 0, purpose: "save" });
  assert.deepEqual(shown.w.sent, [{ t: "openAttachment", msgId: "m1", index: 0, purpose: "view" }]);
  // Bytes the shell did not ask for never open a dialog.
  shown.w.emit(bytesOf(0, 2));
  assert.ok(saveDialog(shown.env) === null);
  // A dangerous file type (Desktop isFileDangerous) is never offered: no fetch, a notice.
  for (const name of ["setup.exe", "invoice\u202Efdp.exe", "run.BAT ", "x.js.", "a.scr"]) {
    const d = await chatWithAttachments(name, "ok.png");
    d.r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
    assert.deepEqual(d.w.sent, [], name);
    const note = saveNote(d.env);
    assert.ok(note, name);
    assert.equal(note.querySelector("p").textContent, "Attachment type not allowed for security reasons", "icu:dangerousFileType");
    assert.equal(note.querySelector("button.save"), null, name);
    click(d.env, note.querySelector("button"));
    assert.ok(saveNote(d.env) === null);
    d.r.act({ t: "saveAttachment", msgId: "m1", index: 1 });
    assert.deepEqual(d.w.sent, [{ t: "openAttachment", msgId: "m1", index: 1, purpose: "save" }], `${name}: another file still saves`);
  }
});

// ---- Task 7 minors ----------------------------------------------------------------------------

test("a_save_notice_cannot_be_reopened_at_once", async () => {
  const { env, w, r } = await chatWithAttachments("setup.exe", "ok.png");
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  click(env, saveNote(env).querySelector("button"));
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  assert.ok(saveNote(env) === null, "not again right after Close");
  assert.deepEqual(w.sent, []);
  await sleep(S.SAVE_NOTICE_COOLDOWN_MS + 50);
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  assert.ok(saveNote(env), "after the cooldown");
  // Escape counts as a close too.
  const ev = new env.doc.defaultView.Event("keydown");
  ev.key = "Escape";
  env.doc.querySelector(".overlay").dispatchEvent(ev);
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  assert.ok(saveNote(env) === null);
});

test("a_chat_switch_drops_saves_in_flight", async () => {
  // The old chat's bytes are dropped and wiped; no dialog appears.
  {
    const { env, w, r } = await chatWithAttachments("a.png");
    r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
    r.act({ t: "openConversation", id: "d" });
    const a = bytesOf(0, 2);
    w.emit(a);
    assert.ok(saveDialog(env) === null);
    assert.ok(new Uint8Array(a.bytes).every((x) => x === 0));
    // A new save in the new chat is not blocked by the dropped one.
    w.emit({ t: "messages", convId: "d", items: [msgWith("m9", "d", att(0, "n.png"))], append: false });
    w.sent.length = 0;
    r.act({ t: "saveAttachment", msgId: "m9", index: 0 });
    assert.deepEqual(w.sent, [{ t: "openAttachment", msgId: "m9", index: 0, purpose: "save" }]);
  }
});

// ---- Task 7 fix round 2: a dropped save keeps its slot until the worker answers ----------------

test("dropped_saves_hold_their_slots_until_the_worker_answers", async () => {
  const { env, w, r } = await chatWithAttachments();
  const items = [msgWith("m1", "c", ...[0, 1, 2, 3, 4, 5].map((i) => att(i, `f${i}.png`)))];
  const opens = () => w.sent.filter((c) => c.t === "openAttachment");
  // Switch-then-save, six rounds, no answers: at most MAX_ATTACHMENTS_IN_FLIGHT downloads.
  for (let i = 0; i < 6; i++) {
    r.act({ t: "openConversation", id: "c" });
    w.emit({ t: "messages", convId: "c", items, append: false });
    r.act({ t: "saveAttachment", msgId: "m1", index: i });
    r.act({ t: "openConversation", id: "d" });
  }
  assert.equal(opens().length, S.MAX_ATTACHMENTS_IN_FLIGHT);
  // The same attachment asked again counts again (per key).
  r.act({ t: "openConversation", id: "c" });
  w.emit({ t: "messages", convId: "c", items, append: false });
  r.act({ t: "openAttachment", msgId: "m1", index: 0 });
  assert.equal(opens().length, 4, "no room for a view either");
  // A keep's error for a dropped save's key (no purpose) frees nothing.
  w.emit({ t: "attachmentError", msgId: "m1", index: 0, code: "gone" });
  r.act({ t: "openAttachment", msgId: "m1", index: 5 });
  assert.equal(opens().length, 4);
  // The answers free the slots: bytes (wiped, no dialog) or a tagged error.
  const late = bytesOf(0, 2);
  w.emit(late);
  assert.ok(new Uint8Array(late.bytes).every((x) => x === 0));
  assert.ok(saveDialog(env) === null);
  w.emit({ t: "attachmentError", msgId: "m1", index: 1, code: "network", purpose: "save" });
  r.act({ t: "openAttachment", msgId: "m1", index: 5 });
  r.act({ t: "saveAttachment", msgId: "m1", index: 4 });
  assert.deepEqual(opens().slice(4), [{ t: "openAttachment", msgId: "m1", index: 5, purpose: "view" },
    { t: "openAttachment", msgId: "m1", index: 4, purpose: "save" }]);
  // A view's tagged error does not release a dropped save of another key.
  w.emit({ t: "attachmentError", msgId: "m1", index: 5, code: "gone", purpose: "view" });
  r.act({ t: "openAttachment", msgId: "m1", index: 0 });
  assert.equal(opens().length, 7, "the view's slot only");
  r.act({ t: "openAttachment", msgId: "m1", index: 1 });
  assert.equal(opens().length, 7, "full again");
  // A lock forgets them (the worker answers nothing of an old session).
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c", "d"));
  const fresh = env.renderers.at(-1);
  fresh.act({ t: "openConversation", id: "c" });
  w.emit({ t: "messages", convId: "c", items, append: false });
  w.sent.length = 0;
  for (const index of [0, 1, 2, 3]) fresh.act({ t: "openAttachment", msgId: "m1", index });
  assert.equal(opens().length, 4);
});

test("a_failed_save_frees_its_slot", async () => {
  const { w, r } = await chatWithAttachments();
  const opens = () => w.sent.filter((c) => c.t === "openAttachment");
  for (let i = 0; i < 5; i++) {
    r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
    w.emit({ t: "attachmentError", msgId: "m1", index: 0, code: "network", purpose: "save" });
  }
  assert.equal(opens().length, 5, "each answered failure gives its slot back");
  for (const index of [1, 2, 3, 4]) r.act({ t: "openAttachment", msgId: "m1", index });
  assert.equal(opens().length, 9);
});

// ---- Final review M8 ---------------------------------------------------------------------
test("an_answer_for_a_chat_not_open_carries_no_message_or_record", async () => {
  const { w, r } = await textChat();
  r.act({ t: "sendText", convId: "c", text: "hi", token: TK(1) });
  r.act({ t: "sendText", convId: "c", text: "ho", token: TK(2) });
  r.act({ t: "openConversation", id: "d" });
  const m = { id: "me.7", convId: "c", sender: "me", ts: 7, body: "hi", outgoing: true, status: "sent", attachments: [] };
  const rec = { ...m, id: "me.8", body: "ho", status: "failed" };
  w.emit({ t: "textSendDone", convId: "c", token: TK(1), message: m });
  w.emit({ t: "textSendFailed", convId: "c", token: TK(2), code: "failed", message: "network error", record: rec });
  assert.deepEqual(answers(r), [
    { t: "textSendDone", convId: "c", token: TK(1) },
    { t: "textSendFailed", convId: "c", token: TK(2), code: "failed", message: "network error" },
  ]);
});

// ---- Final review T7 ---------------------------------------------------------------------
test("a_dropped_save_failing_late_does_not_end_a_new_save_of_the_same_key", async () => {
  // Asked again for the same key while the dropped open still runs.
  const again = async () => {
    const x = await chatWithAttachments("a.png");
    x.r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
    x.r.act({ t: "openConversation", id: "d" });
    x.r.act({ t: "openConversation", id: "c" });
    x.w.emit({ t: "messages", convId: "c", items: [msgWith("m1", "c", att(0, "a.png"))], append: false });
    x.r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
    return x;
  };
  // The dropped open fails now (its answer is the first of that key): the new one runs on.
  const s1 = await again();
  s1.w.emit({ t: "attachmentError", msgId: "m1", index: 0, code: "network", purpose: "save" });
  s1.w.emit(bytesOf(0, 2));
  assert.ok(saveDialog(s1.env) !== null, "not ended by the old request's failure");
  // The same for late bytes of a dropped request: wiped, the new request still waits.
  const s2 = await again();
  const old = bytesOf(0, 2);
  s2.w.emit(old);
  assert.ok(new Uint8Array(old.bytes).every((x) => x === 0), "the dropped request's bytes are wiped");
  assert.ok(saveDialog(s2.env) === null, "no dialog for them");
  s2.w.emit(bytesOf(0, 2));
  assert.ok(saveDialog(s2.env) !== null, "the new request's bytes are offered");
});

test("answers_must_carry_their_request_number", async () => {
  const { w, r } = await chatWithAttachments("a.png");
  r.act({ t: "openAttachment", msgId: "m1", index: 0 });
  const seq = w.seqs.get("m1/0")[0];
  assert.ok(Number.isSafeInteger(seq) && seq > 0);
  // Another request's number, or a malformed one, answers nothing.
  for (const bad of [seq + 1, -1, 1.5, "1"]) {
    w.emit({ t: "attachment", msgId: "m1", index: 0, contentType: "image/png", bytes: new ArrayBuffer(1), purpose: "view", seq: bad });
  }
  assert.equal(r.got.filter((u) => u.t === "attachment").length, 0);
  w.emit({ t: "attachment", msgId: "m1", index: 0, contentType: "image/png", bytes: new ArrayBuffer(1), purpose: "view", seq });
  const got = r.got.filter((u) => u.t === "attachment");
  assert.equal(got.length, 1);
  assert.ok(!("seq" in got[0]) && !("purpose" in got[0]), "neither reaches the renderer");
});

// ---- Final review M5 ---------------------------------------------------------------------
test("keeps_in_flight_are_bounded_until_the_worker_answers", async () => {
  const { env, w, r } = await chatWithAttachments("a.png", "b.png", "c.png", "d.png", "e.png");
  const keeps = () => w.sent.filter((c) => c.t === "keepAttachment" || c.t === "unkeepAttachment");
  for (const index of [0, 1, 2, 3, 4]) r.act({ t: "keepAttachment", msgId: "m1", index });
  r.act({ t: "unkeepAttachment", msgId: "m1", index: 0 });
  assert.equal(keeps().length, S.MAX_ATTACHMENTS_IN_FLIGHT);
  assert.deepEqual(r.got.filter((u) => u.t === "attachmentError").map((u) => [u.index, u.code]), [[4, "network"], [0, "network"]],
    "refused as a network failure");
  // An answer for a key not asked for frees nothing; one that was frees one.
  w.emit({ t: "keepDone", msgId: "m1", index: 4 });
  r.act({ t: "keepAttachment", msgId: "m1", index: 4 });
  assert.equal(keeps().length, 4);
  w.emit({ t: "keepDone", msgId: "m1", index: 0 });
  r.act({ t: "keepAttachment", msgId: "m1", index: 4 });
  assert.equal(keeps().length, 5);
  // A lock forgets them.
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c", "d"));
  const fresh = env.renderers.at(-1);
  fresh.act({ t: "openConversation", id: "c" });
  w.emit({ t: "messages", convId: "c", items: [msgWith("m1", "c", ...[0, 1, 2, 3].map((i) => att(i, `f${i}.png`)))], append: false });
  w.sent.length = 0;
  for (const index of [0, 1, 2, 3]) fresh.act({ t: "keepAttachment", msgId: "m1", index });
  assert.equal(keeps().length, 4);
});

// ---- Final review T2 ---------------------------------------------------------------------
/** A reset sent from the dialog of an unlocked shell. */
async function resetSent(env) {
  const u = await unlocked(env);
  u.r.act({ t: "resetData" });
  const d = resetDialog(env);
  typeInto(env, d.querySelector("input"), "RESET");
  click(env, d.querySelector("button.danger"));
  return u;
}
const noticesOf = (env) => env.renderers.flatMap((x) => x.got.filter((u) => u.t === "notice"));

test("a_lock_confirmed_during_an_unanswered_reset_says_reset_failed_after_the_grace", async () => {
  // Re-review T2: lock and the reset's wipe are not serialised, so a lock the worker confirms
  // while the reset is unanswered may leave the vault partly wiped: the user is told.
  const env = fakeEnv();
  env.lockGraceMs = 5;
  const { w, r } = await resetSent(env);
  r.act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  assert.deepEqual(noticesOf(env), [], "not before the grace");
  await sleep(30);
  assert.equal(w.terminated, false);
  assert.deepEqual(noticesOf(env), [{ t: "notice", notice: "resetFailed" }], "once the grace ran out");
  // Once: a later failure of the worker says nothing more.
  w.fail();
  await sleep(10);
  assert.deepEqual(noticesOf(env), [{ t: "notice", notice: "resetFailed" }]);
});

test("a_late_reset_answer_within_the_grace_gives_its_own_notice_and_no_reset_failed", async () => {
  for (const ok of [true, false]) {
    const env = fakeEnv();
    env.lockGraceMs = 30;
    const { w, r } = await resetSent(env);
    r.act({ t: "lock" });
    w.emit({ t: "state", state: "pair" });
    // The worker answers after its session ended (marked late): only the outcome is shown.
    w.emit({ t: "reset", ok, late: true });
    await sleep(60);
    assert.deepEqual(noticesOf(env), [{ t: "notice", notice: ok ? "reset" : "resetFailed" }], String(ok));
    // A late answer nobody waits for is dropped.
    w.emit({ t: "reset", ok: true, late: true });
    assert.equal(noticesOf(env).length, 1);
  }
});

test("a_new_session_during_an_unanswered_reset_still_says_reset_failed", async () => {
  const env = fakeEnv();
  env.lockGraceMs = 5;
  const { w, r } = await resetSent(env);
  r.act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "state", state: "chats" }); // unlocked again before the grace ran out
  await sleep(30);
  // Told on the next pair screen.
  env.renderers.at(-1).act({ t: "lock" });
  w.emit({ t: "state", state: "pair" });
  await sleep(10);
  assert.deepEqual(noticesOf(env), [{ t: "notice", notice: "resetFailed" }]);
});

// ---- Re-review minor 2 -------------------------------------------------------------------
test("view_bytes_not_shown_are_wiped", async () => {
  const { w, r } = await chatWithAttachments("a.png");
  r.act({ t: "openAttachment", msgId: "m1", index: 0 });
  const seq = w.seqs.get("m1/0")[0];
  const wrong = bytesEvent("view", { seq: seq + 1 });
  w.emit(wrong);
  assert.ok(new Uint8Array(wrong.bytes).every((x) => x === 0), "another request's bytes");
  // The chat closed meanwhile: the answer is not shown, and wiped.
  r.act({ t: "openConversation", id: "d" });
  const late = bytesEvent("view", { seq });
  w.emit(late);
  assert.equal(r.got.filter((u) => u.t === "attachment").length, 0);
  assert.ok(new Uint8Array(late.bytes).every((x) => x === 0), "not shown any more");
});

test("a_switch_on_that_ends_without_a_setting_is_still_answered", async () => {
  // The bell ignores clicks until the shell answers: every dead end reports the setting in force.
  const offs = (x) => x.r.got.filter((u) => u.t === "notifySetting" && u.on === false).length;
  for (const answer of ["cancel", "Escape", "allow"]) {
    const x = await notifyChats("default", ["default", "default"]);
    x.r.act({ t: "setNotify", on: true });
    await tick();
    const d = notifyDialog(x.env);
    assert.ok(d);
    const before = offs(x);
    if (answer === "Escape") {
      const esc = new x.env.doc.defaultView.Event("keydown", { bubbles: true });
      Object.defineProperty(esc, "key", { value: "Escape" });
      d.dispatchEvent(esc);
    } else d.querySelector("button." + answer).click();
    await tick();
    assert.equal(notifyDialog(x.env), null, answer);
    assert.equal(offs(x), before + 1, answer);
    assert.deepEqual(notifyCmds(x.w), [], answer);
  }
});

test("a_switch_on_with_another_dialog_open_is_still_answered", async () => {
  const x = await notifyChats("default", ["default"]);
  x.r.act({ t: "setNotify", on: true });
  x.r.act({ t: "openLink", url: "https://example.org/" }); // opens before the browser answers
  const offs = () => x.r.got.filter((u) => u.t === "notifySetting" && u.on === false).length;
  const before = offs();
  await tick();
  assert.equal(notifyDialog(x.env), null, "no second dialog");
  assert.equal(x.env.doc.querySelectorAll("[role=dialog]").length, 1, "the link dialog stays");
  assert.equal(offs(), before + 1);
  assert.deepEqual(notifyCmds(x.w), []);
});

test("content_count_reaches_the_worker_before_the_switch_on", async () => {
  const x = await notifyChats("granted");
  x.r.act({ t: "setNotifyContent", content: "count" });
  x.r.act({ t: "setNotify", on: true });
  assert.deepEqual(x.w.sent.filter((c) => c.t === "setNotify" || c.t === "setNotifyContent"),
    [{ t: "setNotifyContent", content: "count" }, { t: "setNotify", on: true }]);
});

test("conversation_removed_is_forwarded_and_its_messages_are_no_longer_addressable", async () => {
  const { w, r } = await chatWithAttachments("a.png");
  // "m1" is a shown message of the open conversation "c".
  const n = r.got.length;
  w.emit({ t: "conversationRemoved", convId: "c" });
  w.emit({ t: "conversationRemoved", convId: "c", hidden: true }); // malformed: dropped
  assert.deepEqual(r.got.slice(n), [{ t: "conversationRemoved", convId: "c" }]);
  r.act({ t: "removeFailedMessage", convId: "c", messageId: "m1" });
  assert.deepEqual(w.sent, [], "the wiped message cannot be named");
});

test("conversation_removed_of_an_unknown_chat_is_not_forwarded", async () => {
  // Final review M4: only ids the renderer was given (as actionDone/actionFailed).
  const { w, r } = await chatWithAttachments("a.png");
  const n = r.got.length;
  w.emit({ t: "conversationRemoved", convId: "aci:never-listed" });
  assert.deepEqual(r.got.slice(n), []);
});

// ---- closing a chat (phone and tablet back) ----

test("close_conversation_forgets_the_open_chat_in_shell_and_worker", async () => {
  const { w, r } = await openGroup();
  r.act({ t: "closeConversation" });
  assert.deepEqual(w.sent, [{ t: "closeConversation" }]);
  w.sent.length = 0;
  // The closed chat's shown messages are no targets any more.
  const a = { t: "react", convId: "g:abc", msgId: "a.1", emoji: "\u{1F44D}", remove: false };
  const n = r.got.length;
  r.act(a);
  assert.deepEqual(w.sent, []);
  assert.deepEqual(r.got.slice(n), [failedAnswer(a, "bad target")]);
  r.act({ t: "members", convId: "g:abc" });
  r.act({ t: "refreshGroup", convId: "g:abc" });
  r.act({ t: "loadMore", convId: "g:abc", before: 5 });
  assert.deepEqual(w.sent, [], "nothing for the closed chat");
  // Its live messages no longer become targets.
  w.emit({ t: "messages", convId: "g:abc", append: true, items: [gmsg("a.2")] });
  r.act({ ...a, msgId: "a.2" });
  assert.deepEqual(w.sent, []);
  // Nothing open: a second close sends nothing; extra keys are dropped by the parser.
  r.act({ t: "closeConversation" });
  r.act({ t: "closeConversation", convId: "g:abc" });
  assert.deepEqual(w.sent, []);
  // Opened again: everything works as before.
  r.act({ t: "openConversation", id: "g:abc" });
  assert.deepEqual(w.sent[0], { t: "openConversation", convId: "g:abc" });
});

test("close_conversation_lets_the_notifier_show_the_closed_chat", async () => {
  const v = await notifyChats("granted");
  v.w.emit({ t: "notifySetting", on: true });
  v.r.act({ t: "openConversation", id: "a" });
  v.notify.isHidden = false;
  v.w.emit(incoming("a"));
  assert.equal(v.notify.shown.length, 0, "the open chat on screen: no notification");
  v.r.act({ t: "closeConversation" });
  v.w.emit(incoming("a"));
  assert.equal(v.notify.shown.length, 1, "closed: it notifies again");
});

test("close_conversation_drops_saves_in_flight", async () => {
  const { env, w, r } = await chatWithAttachments("a.png");
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  r.act({ t: "closeConversation" });
  const a = bytesOf(0, 2);
  w.emit(a);
  assert.ok(saveDialog(env) === null);
  assert.ok(new Uint8Array(a.bytes).every((x) => x === 0), "the late bytes are wiped");
});

test("close_conversation_only_on_the_chats_screen", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  env.renderers.at(-1).act({ t: "openConversation", id: "c" });
  // The screen changes with the chat open (a lock): a close from the renderer goes nowhere.
  for (const state of ["pair", "link"]) {
    w.emit({ t: "state", state });
    w.sent.length = 0;
    env.renderers.at(-1).act({ t: "closeConversation" });
    assert.deepEqual(w.sent, [], state);
  }
  // Back on the chats screen, with that chat not reopened: still nothing open, nothing sent.
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  w.sent.length = 0;
  env.renderers.at(-1).act({ t: "closeConversation" });
  assert.deepEqual(w.sent, []);
  env.renderers.at(-1).act({ t: "openConversation", id: "c" });
  env.renderers.at(-1).act({ t: "closeConversation" });
  assert.deepEqual(w.sent, [{ t: "openConversation", convId: "c" }, { t: "closeConversation" }]);
});


// ---- the back chain: shell-owned history (phone and tablet) ----------------------------------

const navLevels = (r) => r.got.filter((u) => u.t === "navLevel");
const linkDialog = (env) => env.doc.querySelector("[role=dialog][aria-labelledby=link-title]");

/** Chats screen in `mode` (phone, tablet or desktop) with a history, chats a and b known. */
async function navChats(mode = "phone", { notify } = {}) {
  const N = await import("../build/nav.js");
  const queries = { phone: [N.PHONE_QUERY, N.COARSE_QUERY], tablet: [N.TABLET_QUERY, N.COARSE_QUERY], desktop: [] };
  const layout = fakeLayout(queries[mode]);
  const history = fakeHistory();
  const env = fakeEnv({ layout, history, ...(notify ? { notify } : {}) });
  const h = await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("a", "b"));
  w.sent.length = 0;
  return { env, h, w, r, history, layout, queries };
}

test("desktop_never_touches_history", async () => {
  const { env, w, r, history } = await navChats("desktop");
  assert.equal(history.states.length, 1, "only the page's own entry,");
  assert.equal(history.states[0].nav, "base", "as the base");
  r.act({ t: "openConversation", id: "a" });
  r.act({ t: "navPush", level: "chat" });
  r.act({ t: "navPush", level: "viewer" });
  r.act({ t: "navBack" });
  r.act({ t: "openLink", url: "https://example.org/" });
  assert.ok(linkDialog(env));
  linkDialog(env).querySelector("button.cancel").click();
  history.flush();
  assert.deepEqual(history.pushes, []);
  assert.deepEqual(history.gos, []);
  assert.equal(history.index, 0);
  assert.deepEqual(navLevels(r), []);
  assert.ok(!w.sent.some((c) => c.t.startsWith("nav")), "nothing of it reaches the worker");
  // A malformed one is dropped by the parser anyway; and without env.history nothing breaks.
  const plain = fakeEnv();
  await S.startShell(plain);
  plain.workers[0].emit({ t: "state", state: "chats" });
  plain.renderers[0].act({ t: "navPush", level: "chat" });
  plain.renderers[0].act({ t: "navBack" });
});

test("nav_messages_only_on_the_chats_screen", async () => {
  const N = await import("../build/nav.js");
  const history = fakeHistory();
  const env = fakeEnv({ layout: fakeLayout([N.PHONE_QUERY, N.COARSE_QUERY]), history });
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  r.act({ t: "navPush", level: "chat" }); // no screen yet
  w.emit({ t: "state", state: "pair" });
  r.act({ t: "navPush", level: "chat" });
  w.emit({ t: "state", state: "link" });
  r.act({ t: "navPush", level: "chat" });
  assert.deepEqual(history.pushes, []);
  w.emit({ t: "state", state: "chats" });
  r.act({ t: "navPush", level: "chat" });
  assert.deepEqual(history.navs(), ["base", "chat"]);
});

test("lock_collapses_history_to_the_base_entry", async () => {
  const { env, w, r, history } = await navChats("phone");
  r.act({ t: "openConversation", id: "a" });
  r.act({ t: "navPush", level: "chat" });
  r.act({ t: "navPush", level: "viewer" });
  assert.deepEqual(history.navs(), ["base", "chat", "viewer"]);
  r.act({ t: "lock" });
  assert.deepEqual(history.gos, [-2]);
  history.flush();
  assert.equal(history.index, 0);
  const fresh = env.renderers.at(-1);
  assert.notEqual(fresh, r);
  w.emit({ t: "state", state: "pair" });
  assert.deepEqual(navLevels(fresh), [], "the remounted renderer is told no level");
  assert.deepEqual(navLevels(r), []);
  // The fresh renderer cannot push before the chats screen is back.
  fresh.act({ t: "navPush", level: "chat" });
  assert.deepEqual(history.navs(), ["base"]);
  // A user back now leaves the page.
  history.userBack();
  history.flush();
  assert.equal(history.left, 1);
  // Unlink and other ways off the chats screen collapse too.
  const x = await navChats("tablet");
  x.r.act({ t: "openConversation", id: "a" });
  x.r.act({ t: "navPush", level: "chat" });
  x.w.emit({ t: "state", state: "pair" });
  assert.deepEqual(x.history.gos, [-1]);
  x.history.flush();
  assert.deepEqual(navLevels(x.r), []);
});

test("layout_changes_keep_levels_and_desktop_collapses", async () => {
  // Review Focus 2.
  const { w, r, history, layout, queries } = await navChats("phone");
  r.act({ t: "openConversation", id: "a" });
  r.act({ t: "navPush", level: "chat" });
  r.act({ t: "navPush", level: "viewer" });
  w.sent.length = 0;
  layout.set(queries.tablet);
  history.flush();
  assert.deepEqual(history.navs(), ["base", "chat", "viewer"], "rotation keeps the entries");
  assert.deepEqual(history.gos, []);
  layout.set(queries.phone);
  history.flush();
  assert.deepEqual(history.navs(), ["base", "chat", "viewer"]);
  layout.set(queries.desktop);
  assert.deepEqual(history.gos, [-2], "desktop: back to the base entry");
  history.flush();
  assert.deepEqual(history.navs(), ["base"]);
  assert.deepEqual(navLevels(r), [], "the renderer is not told to close anything");
  assert.deepEqual(w.sent, [], "the chat stays open (no closeConversation)");
  // Desktop: the renderer's reports are dropped.
  r.act({ t: "navPush", level: "chat" });
  assert.deepEqual(history.navs(), ["base"]);
  // Phone again: the renderer re-pushes what it has open.
  layout.set(queries.phone);
  r.act({ t: "navPush", level: "chat" });
  r.act({ t: "navPush", level: "viewer" });
  assert.deepEqual(history.navs(), ["base", "chat", "viewer"]);
  history.userBack();
  history.flush();
  assert.deepEqual(navLevels(r), [{ t: "navLevel", level: "chat" }]);
});

test("back_on_a_shell_dialog_is_cancel", async () => {
  const { env, w, r, history } = await navChats("phone");
  r.act({ t: "openConversation", id: "a" });
  r.act({ t: "navPush", level: "chat" });
  r.act({ t: "openLink", url: "https://example.org/" });
  assert.ok(linkDialog(env));
  assert.deepEqual(history.navs(), ["base", "chat", "dialog"]);
  history.userBack();
  history.flush();
  assert.equal(linkDialog(env), null, "back is the dialog's Cancel");
  assert.ok(!r.inert);
  assert.deepEqual(env.opened, []);
  assert.deepEqual(history.gos, [], "no second history step");
  assert.deepEqual(navLevels(r), [], "the chat stays open");
  assert.deepEqual(history.navs(), ["base", "chat"]);
  // Cancel: its entry goes with one go(-1).
  r.act({ t: "openLink", url: "https://example.org/" });
  linkDialog(env).querySelector("button.cancel").click();
  assert.deepEqual(history.gos, [-1]);
  history.flush();
  assert.deepEqual(history.navs(), ["base", "chat"]);
  // Escape too; and "Open": the window opens and the entry goes.
  r.act({ t: "openLink", url: "https://example.org/" });
  const esc = new env.doc.defaultView.Event("keydown", { bubbles: true });
  Object.defineProperty(esc, "key", { value: "Escape" });
  linkDialog(env).dispatchEvent(esc);
  history.flush();
  r.act({ t: "openLink", url: "https://example.org/" });
  await sleep(S.LINK_OPEN_DELAY_MS + 20);
  linkDialog(env).querySelector("button.open").click();
  history.flush();
  assert.deepEqual(env.opened, ["https://example.org/"]);
  assert.deepEqual(history.gos, [-1, -1, -1]);
  assert.deepEqual(history.navs(), ["base", "chat"]);
  // The reset dialog: back cancels it, nothing reaches the worker.
  w.sent.length = 0;
  r.act({ t: "resetData" });
  assert.deepEqual(history.navs(), ["base", "chat", "dialog"]);
  history.userBack();
  history.flush();
  assert.equal(env.doc.querySelector("[aria-labelledby=reset-title]"), null);
  assert.deepEqual(w.sent, []);
  // The renderer's back while a dialog is on top waits for it.
  r.act({ t: "openLink", url: "https://example.org/" });
  r.act({ t: "navBack" });
  assert.deepEqual(history.navs(), ["base", "chat", "dialog"]);
  linkDialog(env).querySelector("button.cancel").click();
  history.flush();

  assert.deepEqual(history.navs(), ["base"]);

  // The notifications dialog: back is "Not now" (its cooldown is set).
  const notify = fakeNotify("default", ["default"]);
  const x = await navChats("phone", { notify });
  x.r.act({ t: "setNotify", on: true });
  await tick();
  assert.ok(notifyDialog(x.env));
  assert.deepEqual(x.history.navs(), ["base", "dialog"]);
  x.history.userBack();
  x.history.flush();
  assert.equal(notifyDialog(x.env), null);
  assert.deepEqual(x.history.gos, []);
  x.r.act({ t: "setNotify", on: true });
  await tick();
  assert.equal(notify.requests, 1, "Not now's cooldown: no new ask");
  assert.equal(notifyDialog(x.env), null);
});

test("history_state_and_title_hold_no_chat_data", async () => {
  const N = await import("../build/nav.js");
  const history = fakeHistory();
  const env = fakeEnv({ layout: fakeLayout([N.PHONE_QUERY, N.COARSE_QUERY]), history });
  env.doc.title = "signal-web";
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit({ t: "conversations", items: [{ id: "aci:secret-id", kind: "direct", title: "Lena Secret", lastTs: 1, unread: 0, autoKeep: false }] });
  r.act({ t: "openConversation", id: "aci:secret-id" });
  r.act({ t: "navPush", level: "chat" });
  r.act({ t: "navPush", level: "viewer" });
  r.act({ t: "navPush", level: "sheet" });
  r.act({ t: "openLink", url: "https://example.org/secret" });
  r.act({ t: "navPush", level: "chat", id: "aci:secret-id" }); // refused by the parser
  const all = [...history.pushes, ...history.replaces, ...history.states];
  assert.ok(all.length >= 6);
  for (const st of all) assert.match(JSON.stringify(st), /^\{"nav":"[a-z]+","n":\d+\}$/);
  assert.equal(env.doc.title, "signal-web");
  assert.ok(!JSON.stringify(all).includes("secret"));
});

// ---- fix round 1 -----------------------------------------------------------------------------

test("nav_messages_are_rate_limited", async () => {
  const { env, r, history } = await navChats("phone");
  r.act({ t: "openConversation", id: "a" });
  const calls = () => history.pushes.length + history.gos.length;
  for (let i = 0; i < 100; i++) {
    r.act(i % 2 ? { t: "navBack" } : { t: "navPush", level: "chat" });
    history.flush();
  }
  assert.equal(calls(), S.NAV_BURST, "a burst, then dropped");
  assert.equal(S.NAV_BURST, 20);
  assert.equal(S.NAV_RATE_PER_S, 10);
  env.clock += 1000;
  for (let i = 0; i < 100; i++) {
    r.act(i % 2 ? { t: "navBack" } : { t: "navPush", level: "chat" });
    history.flush();
  }
  assert.equal(calls(), S.NAV_BURST + S.NAV_RATE_PER_S, "refilled at its rate");
  assert.equal(history.left, 0);
});

test("a_dialog_open_across_desktop_gets_its_entry_back", async () => {
  const { env, r, history, layout, queries } = await navChats("phone");
  r.act({ t: "openConversation", id: "a" });
  r.act({ t: "navPush", level: "chat" });
  r.act({ t: "openLink", url: "https://example.org/" });
  assert.deepEqual(history.navs(), ["base", "chat", "dialog"]);
  layout.set(queries.desktop);
  history.flush();
  assert.deepEqual(history.navs(), ["base"]);
  assert.ok(linkDialog(env), "the dialog stays open");
  layout.set(queries.tablet);
  r.act({ t: "navPush", level: "chat" }); // the renderer's re-push waits behind the dialog
  history.flush();
  assert.deepEqual(history.navs(), ["base", "dialog"]);
  history.userBack();
  history.flush();
  assert.equal(linkDialog(env), null, "back cancels it again");
  assert.deepEqual(history.navs(), ["base", "chat"]);
  assert.deepEqual(env.opened, []);
});

// ---- fix round 2 -----------------------------------------------------------------------------

test("a_renderer_looping_the_save_dialog_stays_within_the_nav_budget", async () => {
  const { env, w, r, history } = await navChats("phone");
  const calls = () => history.pushes.length + history.gos.length;
  let opened = 0;
  for (let i = 0; i < 60; i++) {
    r.act({ t: "openConversation", id: "a" });
    w.emit({ t: "messages", convId: "a", items: [msgWith("m1", "a", att(0, "x.txt"))], append: false });
    r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
    w.emit(bytesEvent("save"));
    if (saveDialog(env)) opened++;
    r.act({ t: "openConversation", id: "b" }); // drops the offer with its dialog
    assert.equal(saveDialog(env), null);
    history.flush();
  }
  assert.equal(opened, 60, "the dialog itself still opens");
  assert.ok(calls() <= S.NAV_BURST, `history calls ${calls()} within the burst`);
  assert.deepEqual(history.navs(), ["base"], "no ghost dialog entry");
  assert.equal(history.left, 0);
  env.clock += 1000;
  r.act({ t: "openConversation", id: "a" });
  w.emit({ t: "messages", convId: "a", items: [msgWith("m1", "a", att(0, "x.txt"))], append: false });
  r.act({ t: "saveAttachment", msgId: "m1", index: 0 });
  w.emit(bytesEvent("save"));
  assert.deepEqual(history.navs(), ["base", "dialog"], "refilled: an entry again");
});

test("the_nav_budget_tolerates_a_clock_jumping_back", async () => {
  const { env, r, history } = await navChats("phone");
  r.act({ t: "openConversation", id: "a" });
  const calls = () => history.pushes.length + history.gos.length;
  const taps = (n) => {
    for (let i = 0; i < n; i++) {
      r.act(history.state().nav === "base" ? { t: "navPush", level: "chat" } : { t: "navBack" });
      history.flush();
    }
  };
  taps(1);
  env.clock -= 3_600_000; // the clock was set back an hour
  taps(1);
  assert.equal(calls(), 2, "still within the burst");
  taps(100);
  assert.equal(calls(), S.NAV_BURST, "and no more than the burst");
  env.clock += 1000;
  taps(100);
  assert.equal(calls(), S.NAV_BURST + S.NAV_RATE_PER_S, "refills from the new time");
});

test("the_default_rate_limit_clock_ignores_wall_clock_jumps", async () => {
  const N = await import("../build/nav.js");
  const history = fakeHistory();
  const env = fakeEnv({ layout: fakeLayout([N.PHONE_QUERY, N.COARSE_QUERY]), history });
  delete env.now;
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("c"));
  r.act({ t: "openConversation", id: "c" });
  const sends = () => w.sent.filter((c) => c.t === "sendText").length;
  const calls = () => history.pushes.length + history.gos.length;
  const flood = () => {
    for (let i = 0; i < 50; i++) {
      r.act({ t: "sendText", convId: "c", text: "m" + i });
      r.act(history.state().nav === "base" ? { t: "navPush", level: "chat" } : { t: "navBack" });
      history.flush();
    }
  };
  flood();
  const before = { sends: sends(), calls: calls() };
  const real = Date.now;
  Date.now = () => real() + 3_600_000;
  try {
    flood();
  } finally {
    Date.now = real;
  }
  // At most what the real time passed in between refills, never a fresh burst.
  assert.ok(sends() - before.sends < S.SEND_BURST, `sends ${sends() - before.sends}`);
  assert.ok(calls() - before.calls < S.NAV_BURST, `history calls ${calls() - before.calls}`);
});

// ---- voice notes (Task 5): the shell's mic, strip and preview; the send ----------------------

/** A fake VoiceEnv (as voice.test.mjs): context, MediaStream, AudioWorkletNode, timers on a fake clock. */
function fakeVoice({ gum = null, supported = true } = {}) {
  const v = {
    t: 1000, contexts: [], streams: [], gumCalls: 0, nodes: [], timers: [],
    supported: () => supported,
    async getUserMedia() {
      v.gumCalls++;
      if (gum) throw gum;
      const tracks = [{ stopped: false, stop() { this.stopped = true; } }];
      const stream = { tracks, getTracks: () => tracks };
      v.streams.push(stream);
      return stream;
    },
    newContext() {
      const ctx = {
        closed: 0, sources: [],
        audioWorklet: { addModule: async () => {} },
        createMediaStreamSource(stream) {
          const s = { stream, connect() {}, disconnect() {} };
          ctx.sources.push(s);
          return s;
        },
        close: async () => { ctx.closed++; },
      };
      v.contexts.push(ctx);
      return ctx;
    },
    newNode(ctx, name, opts) {
      const port = { sent: [], closed: false, onmessage: null, postMessage: (m) => port.sent.push(m), close() { port.closed = true; } };
      const node = { ctx, name, opts, port, onprocessorerror: null, disconnect() {} };
      v.nodes.push(node);
      return node;
    },
    workletUrl: () => "https://app.example/voice-worklet.js",
    now: () => v.t,
    setTimer(fn, ms) { const tm = { fn, at: v.t + ms, done: false }; v.timers.push(tm); return tm; },
    clearTimer(tm) { tm.done = true; },
    /** Moves the clock; due timers fire. */
    advance(ms) {
      v.t += ms;
      for (let fired = true; fired;) {
        fired = false;
        v.timers = v.timers.filter((tm) => !tm.done);
        for (const tm of [...v.timers]) if (!tm.done && tm.at <= v.t) { tm.done = true; fired = true; tm.fn(); }
      }
    },
  };
  return v;
}
const vemit = (node, data) => node.port.onmessage?.({ data });
const vtick = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0)); };
/**
 * A click, keydown or other event the browser would mark trusted (only these work the controls),
 * at a human pace: the shell's clock moves past the input guard first (trustedNow: it does not).
 */
function trusted(env, el, type = "click", props = {}) {
  env.clock += 600;
  return trustedNow(env, el, type, props);
}
function trustedNow(env, el, type = "click", props = {}) {
  const e = new env.doc.defaultView.Event(type, { bubbles: true, cancelable: true });
  Object.defineProperty(e, "isTrusted", { value: true });
  for (const [k, val] of Object.entries(props)) Object.defineProperty(e, k, { value: val });
  el.dispatchEvent(e);
  return e;
}
const micOf = (env) => env.doc.querySelector("button.voice-mic");
const stripOf = (env) => env.doc.querySelector(".voice-strip");
const phaseOf = (env) => stripOf(env)?.dataset.phase ?? null;
const inStrip = (env, sel) => stripOf(env).querySelector(sel);
const voiceStates = (r) => r.got.filter((u) => u.t === "voiceState");
const IDLE = { t: "voiceState", state: "idle", sent: false };
const voiceMsg = { id: "a.1", convId: "a", sender: "a", ts: 1, body: "hi", outgoing: false, status: "received", attachments: [] };

/** Chats a and b, a open with a.1 shown, its Send slot offered; `sent` cleared. */
async function voiceChat({ voice = fakeVoice(), layout, history } = {}) {
  const env = fakeEnv({ voice, layout, history });
  const h = await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("a", "b"));
  r.act({ t: "openConversation", id: "a" });
  w.emit({ t: "messages", convId: "a", items: [voiceMsg], append: true });
  r.act({ t: "voiceSlot", convId: "a", show: true });
  w.sent.length = 0;
  return { env, h, w, r, v: voice, history, layout };
}
/** A trusted click on the mic, and the recorder running. Returns its worklet node. */
async function recording(c) {
  trusted(c.env, micOf(c.env));
  await vtick();
  assert.equal(phaseOf(c.env), "recording");
  return c.v.nodes.at(-1);
}
const complete = (node, over = {}) => vemit(node, {
  type: "complete", lametagFrame: new Uint8Array([0xff, 0xfb]), finalFrame: new Uint8Array([3, 4]), waveform: [0, 128, 255],
  durationS: 1.5, ...over,
});
/** Recording, stopped into the preview. */
async function previewed(c) {
  const node = await recording(c);
  vemit(node, { type: "chunk", chunk: new Uint8Array([1, 2, 3, 4]) });
  c.v.advance(1500);
  trusted(c.env, inStrip(c.env, ".voice-stop"));
  complete(node);
  await vtick();
  assert.equal(phaseOf(c.env), "preview");
  return node;
}
/** The ArrayBuffers given to new Blob() meanwhile (the preview's): to see them zero-filled. */
function blobParts() {
  const Real = globalThis.Blob;
  const parts = [];
  globalThis.Blob = class extends Real {
    constructor(p, o) { super(p, o); parts.push(...p); }
  };
  return { parts, restore: () => { globalThis.Blob = Real; } };
}
const voiceSends = (w) => w.sent.filter((c) => c.t === "sendAttachment");

test("only_a_trusted_click_on_the_shell_mic_records", async () => {
  const VS = await import("../build/voice-strip.js");
  assert.deepEqual(VS.MIC_SLOT_PX, { desktop: { right: 24, bottom: 20 }, tablet: { right: 24, bottom: 20 }, phone: { right: 12, bottom: 20 } });
  const c = await voiceChat();
  const { env, w, r, v } = c;
  const mic = micOf(env);
  assert.ok(mic, "the mic shows at the open chat's free Send slot");
  assert.equal(mic.parentNode, env.doc.body, "shell UI, outside the renderer frame");
  assert.equal(mic.getAttribute("type"), "button");
  assert.equal(mic.getAttribute("aria-label"), "Start recording voice message");
  assert.equal(mic.getAttribute("aria-disabled"), null);
  assert.equal(mic.style.getPropertyValue("--mic-right"), "24px", "MIC_SLOT_PX.desktop");
  assert.equal(mic.style.getPropertyValue("--mic-bottom"), "20px");
  // A click the page made up (not trusted) does nothing; no renderer action does either.
  mic.dispatchEvent(new env.doc.defaultView.Event("click"));
  mic.click();
  r.act({ t: "voiceSlot", convId: "a", show: true });
  await vtick();
  assert.equal(v.contexts.length + v.gumCalls, 0);
  assert.ok(stripOf(env) === null);
  // A renderer's sendAttachment with `voice` is refused, and its buffer zero-filled.
  const forged = sendAct({ convId: "a", fileName: null, voice: { waveform: [1], durationS: 1 } });
  r.act(forged);
  assert.deepEqual(voiceSends(w), []);
  assert.deepEqual([...new Uint8Array(forged.bytes)], [0, 0, 0, 0]);
  // The trusted click: the context is made inside it; the strip opens, the renderer is inert.
  trusted(env, mic);
  assert.equal(v.contexts.length, 1, "the AudioContext is made inside the click");
  assert.equal(phaseOf(env), "starting");
  assert.equal(inStrip(env, ".voice-stop"), null, "no Stop before the microphone records");
  assert.equal(inStrip(env, ".voice-send"), null, "no Send either");
  assert.equal(inStrip(env, ".voice-cancel").textContent, "Cancel");
  assert.equal(r.inert, true);
  assert.ok(micOf(env) === null, "the mic goes while the strip is open");
  assert.deepEqual(voiceStates(r), [{ t: "voiceState", state: "open", sent: false }]);
  await vtick();
  assert.equal(v.gumCalls, 1);
  assert.equal(phaseOf(env), "recording");
  const stop = inStrip(env, ".voice-stop");
  assert.equal(stop.textContent, "Stop");
  assert.equal(stop.getAttribute("aria-label"), "Stop recording");
  assert.equal(inStrip(env, ".voice-send").textContent, "Send");
  assert.equal(inStrip(env, ".voice-hint").textContent,
    "Voice messages are limited to one hour. Recording will stop if you switch to another app.");
  assert.equal(inStrip(env, ".voice-time").textContent, "0:00");
  // Desktop's live levels, newest on the right; the timer runs.
  const node = v.nodes[0];
  vemit(node, { type: "peak", peak: 51 });
  vemit(node, { type: "peak", peak: 255 });
  assert.deepEqual([...stripOf(env).querySelectorAll(".voice-bars span")].map((s) => s.style.getPropertyValue("--h")), ["0.2", "1"]);
  v.advance(1500);
  assert.equal(inStrip(env, ".voice-time").textContent, "0:01");
  // An untrusted click on Stop does nothing.
  inStrip(env, ".voice-stop").click();
  assert.deepEqual(node.port.sent, []);
  trusted(env, inStrip(env, ".voice-cancel"));
  assert.ok(stripOf(env) === null);
  assert.ok(micOf(env), "back after Cancel");
  // Another chat's slot, the slot taken back, a shell dialog open: no mic.
  r.act({ t: "voiceSlot", convId: "b", show: true });
  assert.ok(micOf(env) === null, "not the open chat");
  r.act({ t: "voiceSlot", convId: "a", show: true });
  r.act({ t: "voiceSlot", convId: "a", show: false });
  assert.ok(micOf(env) === null, "taken back");
  r.act({ t: "voiceSlot", convId: "a", show: true });
  r.act({ t: "openLink", url: "https://example.org/" });
  assert.ok(micOf(env) === null, "a shell dialog is open");
  linkDialog(env).querySelector("button.cancel").click();
  assert.ok(micOf(env));
  // A send in flight (R12): the mic waits.
  r.act(sendAct({ convId: "a" }));
  assert.equal(micOf(env).getAttribute("aria-disabled"), "true");
  trusted(env, micOf(env));
  assert.ok(stripOf(env) === null);
  assert.equal(v.contexts.length, 1);
  w.emit({ t: "attachmentSendDone", convId: "a", notSaved: false });
  assert.equal(micOf(env).getAttribute("aria-disabled"), null);
  // The chat closes: gone.
  r.act({ t: "closeConversation" });
  assert.ok(micOf(env) === null);
});

test("stop_preview_send_forwards_one_voice_attachment", async () => {
  const P = await import("../build/protocol.js");
  const c = await voiceChat();
  const { env, w, r, v } = c;
  r.act({ t: "voiceSlot", convId: "a", show: true, replyTo: "a.1" });
  const node = await recording(c);
  vemit(node, { type: "chunk", chunk: new Uint8Array([1, 2, 3, 4]) });
  v.advance(1500);
  trusted(env, inStrip(env, ".voice-stop"));
  assert.deepEqual(node.port.sent, [{ type: "stop" }]);
  assert.ok(v.streams[0].tracks.every((t) => t.stopped), "the microphone is released at once");
  complete(node);
  await vtick();
  assert.equal(phaseOf(env), "preview");
  assert.equal(inStrip(env, ".voice-play").getAttribute("aria-label"), "Play audio attachment");
  assert.equal(inStrip(env, ".voice-discard").textContent, "Discard");
  assert.equal(inStrip(env, ".voice-send").textContent, "Send");
  assert.equal(inStrip(env, ".voice-time").textContent, "0:01");
  // The preview plays in the shell, from a blob: URL of the clip (R5).
  trusted(env, inStrip(env, ".voice-play"));
  assert.equal(env.blobs.length, 1);
  assert.equal(env.blobs[0].type, "audio/mpeg");
  assert.equal(inStrip(env, ".voice-play").getAttribute("aria-label"), "Pause audio attachment");
  trusted(env, inStrip(env, ".voice-send"));
  const sent = voiceSends(w);
  assert.equal(sent.length, 1, "one voice note");
  const cmd = sent[0];
  assert.deepEqual({ ...cmd, bytes: null }, {
    t: "sendAttachment", convId: "a", bytes: null, fileName: null, width: 0, height: 0, caption: null, retryOf: null,
    voice: { waveform: [0, 128, 255], durationS: 1.5 }, replyTo: "a.1",
  });
  assert.deepEqual([...new Uint8Array(cmd.bytes)], [0xff, 0xfb, 3, 4, 3, 4], "the LAME tag frame over the first frame");
  assert.equal(w.transfers.at(-1)[0], cmd.bytes, "a copy of the clip, moved (transferred) to the worker");
  assert.ok(P.parseShellCommand(cmd), "the worker accepts it");
  assert.deepEqual(env.revoked, ["blob:shell/1"], "the preview's URL is revoked");
  // Until the core stored it, the strip waits (sending), the clip kept; no control acts.
  assert.equal(phaseOf(env), "sending");
  assert.equal(inStrip(env, ".voice-send").disabled, true);
  assert.deepEqual(voiceStates(r).at(-1), { t: "voiceState", state: "open", sent: false });
  const before = r.got.length;
  w.emit({ t: "attachmentSendStarted", convId: "a", messageId: "me.9" });
  assert.ok(stripOf(env) === null, "stored: the strip closes");
  assert.deepEqual(voiceStates(r).at(-1), { t: "voiceState", state: "idle", sent: true });
  assert.equal(r.inert, false);
  assert.deepEqual([...new Uint8Array(cmd.bytes)], [0xff, 0xfb, 3, 4, 3, 4], "the worker's copy is the worker's");
  assert.ok(!r.got.some((u) => u.t === "attachment" || (u.t === "sendAttachment")), "nothing of the clip reaches the renderer");
  // R12: the worker's events for the shell's own send stay in the shell; the mic waits for its end.
  w.emit({ t: "attachmentProgress", convId: "a", sent: 1, total: 2 });
  assert.equal(micOf(env).getAttribute("aria-disabled"), "true");
  w.emit({ t: "attachmentSendDone", convId: "a", notSaved: false });
  assert.equal(r.got.length, before + 1, "none posted to the renderer (only voiceState)");
  assert.equal(micOf(env).getAttribute("aria-disabled"), null);
  // The renderer's own sends are answered as before.
  r.act(sendAct({ convId: "a" }));
  w.emit({ t: "attachmentSendFailed", convId: "a", error: "network", notSaved: false });
  assert.equal(r.got.at(-1).t, "attachmentSendFailed");
});

test("send_while_recording_stops_first_and_a_bad_reply_is_refused", async () => {
  const c = await voiceChat();
  const { env, w, r } = c;
  let node = await recording(c);
  trusted(env, inStrip(env, ".voice-send"));
  assert.deepEqual(node.port.sent, [{ type: "stop" }], "Send stops the recording first");
  assert.deepEqual(voiceSends(w), []);
  complete(node);
  await vtick();
  assert.equal(voiceSends(w).length, 1);
  assert.equal(voiceSends(w)[0].replyTo, undefined);
  w.emit({ t: "attachmentSendDone", convId: "a", notSaved: false });
  // A reply the chat never showed: refused as any send's, the clip zero-filled, the error shown.
  r.act({ t: "voiceSlot", convId: "a", show: true, replyTo: "not.shown" });
  const parts = blobParts();
  try {
    node = await recording(c);
    trusted(env, inStrip(env, ".voice-stop"));
    complete(node);
    await vtick();
    trusted(env, inStrip(env, ".voice-play"));
    trusted(env, inStrip(env, ".voice-send"));
  } finally { parts.restore(); }
  assert.equal(voiceSends(w).length, 1, "nothing more sent");
  // A refusal that would come again (a reply this chat never showed): Discard only, no Send.
  assert.equal(phaseOf(env), "refused");
  assert.equal(inStrip(env, ".voice-text").textContent, "There was an error with the voice recorder.");
  assert.deepEqual([...stripOf(env).querySelectorAll("button")].map((b) => b.textContent), ["Discard"]);
  assert.ok(new Uint8Array(parts.parts[0]).some((x) => x !== 0), "the clip is kept");
  trusted(env, inStrip(env, ".voice-discard"));
  assert.ok(parts.parts[0].byteLength > 0 && new Uint8Array(parts.parts[0]).every((x) => x === 0), "Discard zero-fills it");
  assert.ok(stripOf(env) === null);
  assert.deepEqual(voiceStates(r).at(-1), IDLE);
});

test("cancel_and_discard_send_nothing_and_zero_fill", async () => {
  const c = await voiceChat();
  const { env, w, r, v } = c;
  // Cancel while recording.
  const node = await recording(c);
  const chunk = new Uint8Array([5, 5, 5]);
  vemit(node, { type: "chunk", chunk });
  trusted(env, inStrip(env, ".voice-cancel"));
  assert.deepEqual([...chunk], [0, 0, 0], "what was recorded is zero-filled");
  assert.ok(v.streams[0].tracks.every((t) => t.stopped));
  assert.equal(v.contexts[0].closed, 1);
  assert.ok(node.port.closed);
  assert.ok(stripOf(env) === null);
  assert.deepEqual(voiceStates(r).at(-1), IDLE);
  // Discard after the preview (and Escape, which is Discard there).
  for (const how of ["discard", "escape"]) {
    const parts = blobParts();
    try {
      await previewed(c);
      trusted(env, inStrip(env, ".voice-play"));
      if (how === "discard") trusted(env, inStrip(env, ".voice-discard"));
      else assert.equal(trusted(env, inStrip(env, ".voice-play"), "keydown", { key: "Escape" }).defaultPrevented, true);
    } finally { parts.restore(); }
    assert.ok(stripOf(env) === null, how);
    const clip = new Uint8Array(parts.parts[0]);
    assert.ok(clip.length === 6 && clip.every((x) => x === 0), `${how}: the clip is zero-filled`);
    assert.deepEqual(voiceStates(r).at(-1), IDLE);
    assert.equal(env.revoked.at(-1), `blob:shell/${env.blobs.length}`, "its URL revoked");
  }
  assert.deepEqual(voiceSends(w), []);
  // Escape while recording is Cancel.
  const n2 = await recording(c);
  trusted(env, inStrip(env, ".voice-stop"), "keydown", { key: "Escape" });
  assert.ok(stripOf(env) === null);
  assert.ok(n2.port.closed);
  assert.deepEqual(voiceSends(w), []);
});

test("lock_during_recording_stops_the_mic_and_sends_nothing", async () => {
  // A user lock while recording.
  let c = await voiceChat();
  let node = await recording(c);
  const chunk = new Uint8Array([7, 7]);
  vemit(node, { type: "chunk", chunk });
  c.r.act({ t: "lock" });
  assert.ok(c.v.streams[0].tracks.every((t) => t.stopped), "the microphone stops");
  assert.equal(c.v.contexts[0].closed, 1, "the AudioContext closes");
  assert.ok(node.port.closed, "the worklet's port closes");
  assert.deepEqual([...chunk], [0, 0]);
  assert.ok(stripOf(c.env) === null);
  assert.ok(micOf(c.env) === null);
  assert.deepEqual(voiceStates(c.r).at(-1), IDLE);
  assert.deepEqual(c.w.sent.map((x) => x.t), ["lock"]);
  // A late "complete" sends nothing.
  complete(node);
  await vtick();
  assert.deepEqual(voiceSends(c.w), []);
  // Locking (any path), unlink and reset while previewing: the clip is zero-filled, nothing sent.
  for (const ev of [{ t: "locking" }, { t: "unlinked" }, { t: "reset", ok: true }, { t: "state", state: "pair" }]) {
    c = await voiceChat();
    const parts = blobParts();
    try {
      await previewed(c);
      trusted(c.env, inStrip(c.env, ".voice-play"));
      c.w.emit(ev);
    } finally { parts.restore(); }
    assert.ok(stripOf(c.env) === null, ev.t);
    assert.ok(micOf(c.env) === null, ev.t);
    assert.ok(new Uint8Array(parts.parts[0]).every((x) => x === 0), `${ev.t}: the clip is zero-filled`);
    assert.deepEqual(c.env.revoked.filter((u) => u === "blob:shell/1"), ["blob:shell/1"], `${ev.t}: its URL revoked`);
    assert.deepEqual(voiceSends(c.w), [], ev.t);
  }
  // The shell stops (another tab took the lock) while recording.
  c = await voiceChat();
  node = await recording(c);
  c.env.lostCb();
  assert.ok(node.port.closed);
  assert.ok(c.v.streams[0].tracks.every((t) => t.stopped));
  assert.ok(stripOf(c.env) === null);
});

test("hiding_the_tab_stops_into_preview", async () => {
  const c = await voiceChat();
  const { env, v } = c;
  let node = await recording(c);
  vemit(node, { type: "chunk", chunk: new Uint8Array([1, 2, 3, 4]) });
  Object.defineProperty(env.doc, "visibilityState", { value: "hidden", configurable: true });
  env.doc.dispatchEvent(new env.doc.defaultView.Event("visibilitychange"));
  assert.deepEqual(node.port.sent, [{ type: "stop" }], "the encoder flushes");
  assert.ok(v.streams[0].tracks.every((t) => t.stopped));
  complete(node);
  await vtick();
  assert.equal(phaseOf(env), "preview", "the whole clip waits in the preview");
  Object.defineProperty(env.doc, "visibilityState", { value: "visible", configurable: true });
  trusted(env, inStrip(env, ".voice-discard"));
  // A window blur too (Desktop's rule), and nothing before the microphone records.
  trusted(env, micOf(env));
  env.doc.defaultView.dispatchEvent(new env.doc.defaultView.Event("blur"));
  assert.equal(phaseOf(env), "starting", "the permission prompt may blur the window: no stop then");
  await vtick();
  node = v.nodes.at(-1);
  env.doc.defaultView.dispatchEvent(new env.doc.defaultView.Event("blur"));
  assert.deepEqual(node.port.sent, [{ type: "stop" }]);
  complete(node);
  await vtick();
  assert.equal(phaseOf(env), "preview");
});

test("denied_shows_the_refusal_and_ok_closes", async () => {
  for (const [name, phase, text] of [
    ["NotAllowedError", "denied", "To send voice messages, allow Signal Web to access your microphone."],
    ["NotReadableError", "error", "There was an error with the voice recorder."],
  ]) {
    const v = fakeVoice({ gum: Object.assign(new Error("x"), { name }) });
    const c = await voiceChat({ voice: v });
    trusted(c.env, micOf(c.env));
    await vtick();
    assert.equal(phaseOf(c.env), phase, name);
    assert.equal(inStrip(c.env, ".voice-text").textContent, text);
    assert.equal(stripOf(c.env).querySelector("[role=alertdialog]").getAttribute("aria-labelledby"), "voice-text");
    assert.equal(inStrip(c.env, ".voice-stop"), null);
    assert.equal(v.contexts[0].closed, 1, "nothing left running");
    trusted(c.env, inStrip(c.env, ".voice-ok"));
    assert.ok(stripOf(c.env) === null);
    assert.deepEqual(voiceStates(c.r).at(-1), IDLE);
    assert.equal(c.r.inert, false);
    // The mic works again after OK.
    trusted(c.env, micOf(c.env));
    assert.equal(v.contexts.length, 2, name);
  }
});

test("a_failed_or_silent_recorder_shows_the_error", async () => {
  const c = await voiceChat();
  const { env, v, w } = c;
  // The worklet fails while recording (onError).
  let node = await recording(c);
  vemit(node, { type: "bogus" });
  assert.equal(phaseOf(env), "error");
  assert.ok(v.streams[0].tracks.every((t) => t.stopped));
  trusted(env, inStrip(env, ".voice-ok"));
  // A stop the worklet never answers (STOP_WAIT_MS): the error, never a silent end.
  node = await recording(c);
  trusted(env, inStrip(env, ".voice-stop"));
  v.advance(3000);
  await vtick();
  assert.equal(phaseOf(env), "error");
  trusted(env, inStrip(env, ".voice-ok"));
  // An unusable result (no LAME tag frame): the error too.
  node = await recording(c);
  trusted(env, inStrip(env, ".voice-send"));
  complete(node, { lametagFrame: null });
  await vtick();
  assert.equal(phaseOf(env), "error");
  assert.deepEqual(voiceSends(w), []);
});

test("the_hour_limit_offers_discard_or_send_anyway", async () => {
  const c = await voiceChat();
  const { env, w, v } = c;
  let node = await recording(c);
  v.advance(3_600_000);
  assert.deepEqual(node.port.sent, [{ type: "stop" }], "the recorder stops at the hour");
  complete(node, { durationS: 3600 });
  await vtick();
  assert.equal(phaseOf(env), "limit");
  assert.equal(inStrip(env, ".voice-text").textContent,
    "Voice message recording stopped because the maximum time limit was reached.");
  assert.deepEqual([...stripOf(env).querySelectorAll("button")].map((b) => b.textContent), ["Discard", "Send anyway"]);
  trusted(env, inStrip(env, ".voice-send"));
  assert.equal(voiceSends(w).length, 1);
  assert.deepEqual(voiceSends(w)[0].voice, { waveform: [0, 128, 255], durationS: 3600 });
  w.emit({ t: "attachmentSendDone", convId: "a", notSaved: false });
  // Discard there sends nothing.
  node = await recording(c);
  v.advance(3_600_000);
  complete(node);
  await vtick();
  trusted(env, inStrip(env, ".voice-discard"));
  assert.ok(stripOf(env) === null);
  assert.equal(voiceSends(w).length, 1);
});

test("unsupported_browser_shows_a_disabled_mic_with_the_tooltip", async () => {
  for (const voice of [fakeVoice({ supported: false }), undefined]) {
    const env = fakeEnv(voice ? { voice } : {});
    await S.startShell(env);
    const [w] = env.workers;
    const [r] = env.renderers;
    w.emit({ t: "state", state: "chats" });
    w.emit(convs("a"));
    r.act({ t: "openConversation", id: "a" });
    r.act({ t: "voiceSlot", convId: "a", show: true });
    const mic = micOf(env);
    assert.ok(mic);
    assert.equal(mic.getAttribute("aria-disabled"), "true");
    assert.equal(mic.getAttribute("title"), "Your browser can't record voice messages");
    assert.equal(mic.getAttribute("aria-label"), "Your browser can't record voice messages");
    trusted(env, mic);
    await vtick();
    assert.ok(stripOf(env) === null);
    assert.equal(voice?.contexts.length ?? 0, 0);
  }
});

test("phone_back_cancels_the_strip", async () => {
  const N = await import("../build/nav.js");
  const history = fakeHistory();
  const c = await voiceChat({ layout: fakeLayout([N.PHONE_QUERY, N.COARSE_QUERY]), history });
  const { env, r } = c;
  assert.equal(micOf(env).style.getPropertyValue("--mic-right"), "12px", "MIC_SLOT_PX.phone");
  assert.equal(micOf(env).style.getPropertyValue("--mic-bottom"), "20px");
  const node = await recording(c);
  assert.equal(history.navs().at(-1), "dialog", "the strip has its own entry");
  history.userBack();
  history.flush();
  assert.ok(stripOf(env) === null);
  assert.ok(node.port.closed);
  assert.ok(c.v.streams[0].tracks.every((t) => t.stopped));
  assert.deepEqual(voiceStates(r).at(-1), IDLE);
  // The layout moves the mic (tablet: Desktop's padding).
  c.layout.set([N.TABLET_QUERY, N.COARSE_QUERY]);
  assert.equal(micOf(env).style.getPropertyValue("--mic-right"), "24px");
});

// ---- voice notes, fix round 1 ------------------------------------------------------------------

/** Preview, play (its Blob part is the kept clip), Send: the strip waits in "sending". */
async function sentAndWaiting(c) {
  const parts = blobParts();
  try {
    await previewed(c);
    trusted(c.env, inStrip(c.env, ".voice-play"));
  } finally { parts.restore(); }
  trusted(c.env, inStrip(c.env, ".voice-send"));
  assert.equal(phaseOf(c.env), "sending");
  return parts.parts[0];
}

test("a_voice_note_refused_before_it_is_stored_keeps_the_clip_for_send_again_or_discard", async () => {
  // Refusals that may pass later (one that would come again: core_refusals_that_would_come_again_...).
  for (const error of ["cancelled", "send failed", "network"]) {
    for (const notSaved of [false, true]) {
      const c = await voiceChat();
      const { env, w, r } = c;
      const clip = await sentAndWaiting(c);
      const before = r.got.length;
      w.emit({ t: "attachmentSendFailed", convId: "a", error, notSaved });
      const label = `${error} ${notSaved}`;
      assert.equal(phaseOf(env), "failed", label);
      assert.equal(inStrip(env, ".voice-text").textContent, "There was an error with the voice recorder.", label);
      assert.deepEqual([...stripOf(env).querySelectorAll("button")].map((b) => b.textContent), ["Discard", "Send"], label);
      assert.ok(new Uint8Array(clip).some((x) => x !== 0), `${label}: the clip is kept`);
      assert.equal(r.got.length, before, `${label}: nothing reaches the renderer (R12)`);
      if (error === "network") {
        // Send again: a fresh copy goes; once stored, the strip closes as sent.
        trusted(env, inStrip(env, ".voice-send"));
        assert.equal(voiceSends(w).length, 2, label);
        assert.equal(phaseOf(env), "sending");
        w.emit({ t: "attachmentSendStarted", convId: "a", messageId: "me.9" });
        assert.ok(stripOf(env) === null);
        assert.deepEqual(voiceStates(r).at(-1), { t: "voiceState", state: "idle", sent: true });
        assert.ok(new Uint8Array(clip).every((x) => x === 0), `${label}: the shell's clip is zero-filled once stored`);
      } else {
        trusted(env, inStrip(env, ".voice-discard"));
        assert.ok(stripOf(env) === null);
        assert.ok(new Uint8Array(clip).every((x) => x === 0), `${label}: Discard zero-fills it`);
        assert.deepEqual(voiceStates(r).at(-1), IDLE);
        assert.equal(voiceSends(w).length, 1);
      }
    }
  }
});

test("a_voice_note_that_fails_after_it_was_stored_says_so_only_if_not_saved", async () => {
  const T = await import("../build/renderer/texts.js");
  const c = await voiceChat();
  const { w, r, env } = c;
  await sentAndWaiting(c);
  w.emit({ t: "attachmentSendStarted", convId: "a", messageId: "me.9" });
  assert.ok(stripOf(env) === null);
  // Stored as failed: its message shows it (silent by design here).
  let before = r.got.length;
  w.emit({ t: "attachmentSendFailed", convId: "a", error: "network", notSaved: false });
  assert.equal(r.got.length, before);
  // Not even the failure could be saved: the renderer is told, with a fixed text.
  await sentAndWaiting(c);
  w.emit({ t: "attachmentSendStarted", convId: "a", messageId: "me.10" });
  before = r.got.length;
  w.emit({ t: "attachmentSendFailed", convId: "a", error: "network", notSaved: true });
  const VC = await import("../build/voice-controller.js");
  assert.deepEqual(r.got.slice(before), [{ t: "error", where: "send", code: "failed", message: VC.VOICE_SEND_FAILED_TEXT }]);
  assert.equal(VC.VOICE_SEND_FAILED_TEXT, T.sendErrorText("send failed"), "the renderer's own text for a failed send");
});

test("the_renderer_cannot_cancel_the_shells_voice_upload", async () => {
  const c = await voiceChat();
  const { w, r } = c;
  await sentAndWaiting(c);
  w.emit({ t: "attachmentSendStarted", convId: "a", messageId: "me.9" });
  r.act({ t: "cancelAttachmentSend", convId: "a" });
  assert.ok(!w.sent.some((x) => x.t === "cancelAttachmentSend"), "the voice upload is the shell's");
  r.act({ t: "cancelAttachmentSend", convId: "b" });
  assert.deepEqual(w.sent.at(-1), { t: "cancelAttachmentSend", convId: "b" }, "other chats as before");
  w.emit({ t: "attachmentSendDone", convId: "a", notSaved: false });
  r.act({ t: "cancelAttachmentSend", convId: "a" });
  assert.deepEqual(w.sent.at(-1), { t: "cancelAttachmentSend", convId: "a" }, "once it ended, as before");
});

test("the_mic_and_the_strips_send_ignore_clicks_right_after_they_appear", async () => {
  const VC = await import("../build/voice-controller.js");
  assert.equal(VC.VOICE_INPUT_GUARD_MS, 500);
  const c = await voiceChat();
  const { env, v, w, r } = c;
  // The slot flips in under a click: the mic that just appeared ignores it.
  r.act({ t: "voiceSlot", convId: "a", show: false });
  r.act({ t: "voiceSlot", convId: "a", show: true });
  env.clock += 499;
  trustedNow(env, micOf(env));
  assert.ok(stripOf(env) === null);
  assert.equal(v.contexts.length, 0);
  env.clock += 1;
  trustedNow(env, micOf(env));
  assert.equal(phaseOf(env), "starting");
  await vtick();
  assert.equal(phaseOf(env), "recording");
  // Send sits where the mic was: a second click at once does nothing; Stop and Cancel work.
  trustedNow(env, inStrip(env, ".voice-send"));
  env.clock += 499;
  trustedNow(env, inStrip(env, ".voice-send"));
  assert.deepEqual(v.nodes[0].port.sent, []);
  env.clock += 1;
  trustedNow(env, inStrip(env, ".voice-send"));
  assert.deepEqual(v.nodes[0].port.sent, [{ type: "stop" }]);
  complete(v.nodes[0]);
  await vtick();
  assert.equal(voiceSends(w).length, 1);
  // The preview's Send too, right after the preview appears.
  w.emit({ t: "attachmentSendDone", convId: "a", notSaved: false });
  const node = await recording(c);
  trusted(env, inStrip(env, ".voice-stop"));
  complete(node);
  await vtick();
  trustedNow(env, inStrip(env, ".voice-send"));
  assert.equal(phaseOf(env), "preview");
  assert.equal(voiceSends(w).length, 1);
  // The strip names no chat (as Desktop's): only its own controls and time.
  assert.deepEqual([...stripOf(env).querySelectorAll("button")].map((b) => b.textContent), ["Discard", "", "Send"]);
});

test("the_level_bars_keep_moving_once_400_are_kept", async () => {
  const c = await voiceChat();
  const node = await recording(c);
  for (const p of [5, 5, 51, ...Array(396).fill(0), 5]) vemit(node, { type: "peak", peak: p });
  const bars = () => [...stripOf(c.env).querySelectorAll(".voice-bars span")].map((s) => s.style.getPropertyValue("--h"));
  assert.equal(bars().length, 400);
  assert.equal(bars()[2], "0.2");
  vemit(node, { type: "peak", peak: 5 }); // the same first and last level as before
  assert.equal(bars().length, 400);
  assert.equal(bars()[1], "0.2", "shifted by one");
});

test("closing_the_preview_lets_go_of_its_audio", async () => {
  const c = await voiceChat();
  const { env } = c;
  const audios = [];
  const create = env.doc.createElement.bind(env.doc);
  env.doc.createElement = (name) => {
    const el = create(name);
    if (name === "audio") {
      el.calls = [];
      el.play = () => { el.calls.push("play"); return Promise.resolve(); };
      el.pause = () => el.calls.push("pause");
      el.load = () => el.calls.push(el.hasAttribute("src") ? "load with src" : "load");
      audios.push(el);
    }
    return el;
  };
  await previewed(c);
  trusted(env, inStrip(env, ".voice-play"));
  trusted(env, inStrip(env, ".voice-discard"));
  assert.equal(audios.length, 1);
  assert.deepEqual(audios[0].calls, ["play", "pause", "load"], "paused, its src removed, then load()");
  assert.equal(audios[0].hasAttribute("src"), false);
});

test("the_strips_history_entry_takes_nothing_of_the_renderers_nav_budget", async () => {
  const N = await import("../build/nav.js");
  const history = fakeHistory();
  const c = await voiceChat({ layout: fakeLayout([N.PHONE_QUERY, N.COARSE_QUERY]), history });
  const { env, r } = c;
  // The renderer spends the whole budget, right before the user's click (no time to refill).
  env.clock += 600;
  for (let i = 0; i < S.NAV_BURST + 5; i++) r.act({ t: "navPush", level: "chat" });
  trustedNow(env, micOf(env));
  await vtick();
  const node = c.v.nodes.at(-1);
  assert.equal(phaseOf(env), "recording");
  assert.equal(history.navs().at(-1), "dialog", "the strip still has its own entry");
  history.userBack();
  history.flush();
  assert.ok(stripOf(env) === null, "back cancels it");
  assert.ok(node.port.closed);
  assert.deepEqual(voiceStates(r).at(-1), IDLE);
});

test("a_voice_slot_off_the_chats_screen_or_for_an_unknown_chat_is_refused", async () => {
  const env = fakeEnv({ voice: fakeVoice() });
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  // Off the chats screen (link): dropped, even once that chat is known and open.
  w.emit({ t: "state", state: "link" });
  r.act({ t: "voiceSlot", convId: "a", show: true });
  w.emit({ t: "state", state: "chats" });
  w.emit(convs("a", "b"));
  r.act({ t: "openConversation", id: "a" });
  assert.ok(micOf(env) === null, "off the chats screen");
  // An unknown chat: dropped, even once it becomes known and open.
  r.act({ t: "voiceSlot", convId: "c", show: true });
  w.emit(convs("a", "b", "c"));
  r.act({ t: "openConversation", id: "c" });
  assert.ok(micOf(env) === null, "unknown when offered");
  r.act({ t: "voiceSlot", convId: "c", show: true });
  assert.ok(micOf(env), "offered again once known: shown");
});

test("a_hidden_tab_after_the_permission_prompt_shows_the_error_and_keeps_nothing", async () => {
  // Hidden when the microphone opens: nothing was recorded, the error says so (never a silent close).
  let c = await voiceChat();
  trusted(c.env, micOf(c.env));
  assert.equal(phaseOf(c.env), "starting");
  Object.defineProperty(c.env.doc, "visibilityState", { value: "hidden", configurable: true });
  await vtick();
  assert.equal(phaseOf(c.env), "error");
  assert.equal(inStrip(c.env, ".voice-text").textContent, "There was an error with the voice recorder.");
  assert.ok(c.v.streams[0].tracks.every((t) => t.stopped));
  assert.equal(c.v.contexts[0].closed, 1);
  assert.deepEqual(voiceSends(c.w), []);
  trusted(c.env, inStrip(c.env, ".voice-ok"));
  assert.deepEqual(voiceStates(c.r).at(-1), IDLE);
  // A window without focus (a blur during the prompt) records: the click was the user's.
  c = await voiceChat();
  trusted(c.env, micOf(c.env));
  c.env.doc.hasFocus = () => false;
  c.env.doc.defaultView.dispatchEvent(new c.env.doc.defaultView.Event("blur"));
  await vtick();
  assert.equal(phaseOf(c.env), "recording");
});

// ---- voice notes, fix round 2 ------------------------------------------------------------------

test("escape_and_back_do_nothing_while_sending_and_a_refusal_then_shows_the_error", async () => {
  const N = await import("../build/nav.js");
  const history = fakeHistory();
  const c = await voiceChat({ layout: fakeLayout([N.PHONE_QUERY, N.COARSE_QUERY]), history });
  const { env, w, r } = c;
  const clip = await sentAndWaiting(c);
  const states = voiceStates(r).length;
  // Escape: nothing (the send already left, as Desktop: no cancel once sent).
  const esc = trusted(env, inStrip(env, ".voice-box"), "keydown", { key: "Escape" });
  assert.equal(esc.defaultPrevented, true);
  assert.equal(phaseOf(env), "sending");
  // A back: nothing either; the strip keeps its own entry (a step forward to it, no push).
  const entry = history.state();
  const pushes = history.pushes.length;
  history.userBack();
  history.flush();
  assert.equal(phaseOf(env), "sending");
  assert.equal(history.navs().at(-1), "dialog", "its entry is back");
  assert.deepEqual(history.state(), entry, "its own entry");
  assert.equal(history.pushes.length, pushes, "nothing pushed from popstate");
  assert.deepEqual(history.gos.at(-1), 1);
  assert.equal(voiceStates(r).length, states, "no idle, no sent: false");
  assert.ok(new Uint8Array(clip).some((x) => x !== 0), "the clip is kept");
  // A refusal before it was stored: the error, the clip still kept.
  w.emit({ t: "attachmentSendFailed", convId: "a", error: "network", notSaved: false });
  assert.equal(phaseOf(env), "failed");
  // Now a back cancels it (Discard).
  history.userBack();
  history.flush();
  assert.ok(stripOf(env) === null);
  assert.ok(new Uint8Array(clip).every((x) => x === 0));
  assert.deepEqual(voiceStates(r).at(-1), IDLE);
});

test("the_slot_is_taken_back_with_the_chat", async () => {
  const N = await import("../build/nav.js");
  const c = await voiceChat({ layout: fakeLayout([N.PHONE_QUERY, N.COARSE_QUERY]), history: fakeHistory() });
  const { env, r } = c;
  assert.ok(micOf(env));
  // The renderer's order on a phone back: closeConversation, then the slot's take-back.
  r.act({ t: "closeConversation" });
  r.act({ t: "voiceSlot", convId: "a", show: false });
  assert.ok(micOf(env) === null);
  r.act({ t: "openConversation", id: "a" });
  assert.ok(micOf(env) === null, "reopened: no mic until the renderer offers the slot again");
  r.act({ t: "voiceSlot", convId: "a", show: true });
  assert.ok(micOf(env));
  // Without a take-back (another chat opened, then this one again): cleared with the chat.
  r.act({ t: "openConversation", id: "b" });
  r.act({ t: "openConversation", id: "a" });
  assert.ok(micOf(env) === null);
  // A take-back with no chat open is accepted too.
  r.act({ t: "voiceSlot", convId: "a", show: true });
  r.act({ t: "closeConversation" });
  r.act({ t: "voiceSlot", convId: "a", show: false });
  r.act({ t: "openConversation", id: "a" });
  assert.ok(micOf(env) === null);
});

// ---- voice notes, final review fixes ------------------------------------------------------------

test("a_worker_failure_while_sending_shows_the_error_and_ok_closes", async () => {
  // Final review I1: a worker that fails after the voice note went to it never answers, so the
  // strip leaves "sending" for its error phase (OK closes it, the clip is zero-filled).
  const c = await voiceChat();
  const { env, w, r } = c;
  const clip = await sentAndWaiting(c);
  w.fail();
  assert.equal(phaseOf(env), "error");
  assert.equal(inStrip(env, ".voice-text").textContent, "There was an error with the voice recorder.");
  assert.deepEqual([...stripOf(env).querySelectorAll("button")].map((b) => b.textContent), ["OK"]);
  assert.deepEqual(r.got.at(-1), { t: "coreFailed" }, "the renderer is told as before");
  // Escape closes it now.
  trusted(env, inStrip(env, ".voice-box"), "keydown", { key: "Escape" });
  assert.ok(stripOf(env) === null);
  assert.ok(new Uint8Array(clip).every((x) => x === 0), "the clip is zero-filled");
  assert.deepEqual(voiceStates(r).at(-1), IDLE);
  assert.equal(r.inert, false, "the renderer is usable again");
  // The worker was terminated (a_worker_failure_while_a_voice_note_waits_terminates_the_worker):
  // nothing of it reaches the renderer any more.
  const before = r.got.length;
  w.emit({ t: "attachmentSendStarted", convId: "a", messageId: "me.9" });
  w.emit({ t: "attachmentSendDone", convId: "a", notSaved: false });
  assert.equal(r.got.length, before);
  // Outside "sending", a worker failure leaves the strip alone (the preview is kept).
  const d = await voiceChat();
  await previewed(d);
  d.w.fail();
  assert.equal(phaseOf(d.env), "preview");
});

test("a_worker_failure_while_a_voice_note_waits_terminates_the_worker", async () => {
  // Final Rulings: a failed worker may still run (an error event is not its end); with the voice
  // note waiting it is terminated, so it can never store the note behind the error. The strip
  // stays modal with the error; closing it (OK, Escape or a back) shows the locked view at once
  // (forceLock: every pending set goes), and the next unlock starts a fresh worker.
  const c = await voiceChat();
  const { env, w, h, r } = c;
  // Pending work of the renderer meanwhile: a text send (with its token), a group retry, a view.
  w.emit({ t: "conversations", items: [group("ok")] });
  const failedGroupMsg = { id: "me.5", convId: "g:abc", sender: "me", ts: 5, body: "hi", outgoing: true, status: "sent",
    attachments: [], notDelivered: 1, notDeliveredNames: ["Unknown member"] };
  r.act({ t: "openConversation", id: "g:abc" });
  w.emit({ t: "messages", convId: "g:abc", append: false, items: [failedGroupMsg] });
  r.act({ t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
  r.act({ t: "openConversation", id: "a" });
  w.emit({ t: "messages", convId: "a", items: [voiceMsg, msgWith("m1", "a", att(0, "a.png"))], append: false });
  r.act({ t: "sendText", convId: "a", text: "hi", token: TK(1) });
  r.act({ t: "openAttachment", msgId: "m1", index: 0 });
  r.act({ t: "voiceSlot", convId: "a", show: true });
  assert.deepEqual(w.sent.map((x) => x.t).filter((t) => t !== "openConversation"), ["retryGroupSend", "sendText", "openAttachment"]);
  await sentAndWaiting(c);
  w.fail();
  assert.equal(w.terminated, true, "terminated");
  assert.equal(phaseOf(env), "error", "the strip says so (modal until closed)");
  assert.equal(h.screen, "chats", "not yet locked: the error shows first");
  trusted(env, inStrip(env, ".voice-ok"));
  assert.ok(stripOf(env) === null);
  assert.equal(h.screen, "pair", "the locked view at once");
  assert.ok(lockedShown(env.renderers.at(-1)));
  // The next unlock: a fresh worker, and nothing of the old session's pending work remains.
  env.renderers.at(-1).act({ t: "retryPair" });
  assert.equal(env.workers.length, 2, "a fresh worker");
  const w2 = env.workers[1];
  w2.emit({ t: "state", state: "pair" });
  w2.emit({ t: "state", state: "chats" });
  w2.emit(convs("a"));
  w2.emit({ t: "conversations", items: [group("ok")] });
  const r2 = env.renderers.at(-1);
  r2.act({ t: "openConversation", id: "g:abc" });
  w2.emit({ t: "messages", convId: "g:abc", append: false, items: [failedGroupMsg] });
  r2.act({ t: "retryGroupSend", convId: "g:abc", messageId: "me.5" });
  r2.act({ t: "openConversation", id: "a" });
  w2.emit({ t: "messages", convId: "a", items: [msgWith("m1", "a", att(0, "a.png"))], append: false });
  r2.act({ t: "sendText", convId: "a", text: "hi", token: TK(1) });
  r2.act({ t: "openAttachment", msgId: "m1", index: 0 });
  assert.deepEqual(w2.sent.map((x) => x.t).filter((t) => t !== "openConversation"), ["retryGroupSend", "sendText", "openAttachment"],
    "the retry, the token and the view are free again (cleared with the session)");
  // Nothing waiting (no voice send, or one the core already stored): not terminated, as before.
  const d = await voiceChat();
  d.w.fail();
  assert.equal(d.w.terminated, false, "no voice send");
  const e = await voiceChat();
  await sentAndWaiting(e);
  e.w.emit({ t: "attachmentSendStarted", convId: "a", messageId: "me.9" });
  e.w.fail();
  assert.equal(e.w.terminated, false, "stored already: its upload is left to run");
  // Its later answer is still the shell's own (R12): nothing reaches the renderer, and the mic is
  // free again.
  const before = e.r.got.length;
  assert.equal(micOf(e.env).getAttribute("aria-disabled"), "true", "the mic waits for the upload");
  e.w.emit({ t: "attachmentSendDone", convId: "a", notSaved: false });
  assert.equal(e.r.got.length, before, "nothing posted to the renderer");
  assert.equal(micOf(e.env).getAttribute("aria-disabled"), null, "the mic is free");
});

test("a_terminated_workers_pending_views_saves_and_keeps_are_answered_as_failed", async () => {
  // When onWorkerFail terminates the worker, the shell answers what it waited for as the worker
  // does with no session (no tile stays Loading behind the strip's error; the lock that follows
  // clears the rest).
  const c = await voiceChat();
  const { env, w, r } = c;
  w.emit({ t: "messages", convId: "a", items: [msgWith("m1", "a", att(0, "a.png"), att(1, "b.png"), att(2, "c.png"))], append: true });
  r.act({ t: "openAttachment", msgId: "m1", index: 0 });
  r.act({ t: "saveAttachment", msgId: "m1", index: 1 });
  r.act({ t: "keepAttachment", msgId: "m1", index: 2 });
  assert.equal(w.sent.filter((x) => x.t === "openAttachment" || x.t === "keepAttachment").length, 3);
  await sentAndWaiting(c);
  const before = r.got.length;
  w.fail();
  assert.equal(w.terminated, true);
  const errs = r.got.slice(before).filter((u) => u.t === "attachmentError");
  assert.deepEqual(errs.map((u) => [u.index, u.code]).sort(), [[0, "network"], [1, "network"], [2, "network"]],
    "the view, the save and the keep are answered");
  // The strip stays modal with its error; closing it shows the locked view
  // (a_worker_failure_while_a_voice_note_waits_terminates_the_worker).
  assert.equal(phaseOf(env), "error");
});

test("a_slow_or_erroring_worker_still_gets_the_reset", async () => {
  // Final Ruling: Reset is refused only with no worker (worker === null, a defensive check no
  // path reaches); a core that was slow to start or reported an error is still asked.
  // A slow start: the start timeout fired, then the state came. Reset still works.
  const env = fakeEnv();
  env.coreStartTimeoutMs = 5;
  await S.startShell(env);
  const [w] = env.workers;
  await sleep(20);
  w.emit({ t: "state", state: "pair" });
  w.emit({ t: "state", state: "chats" });
  const r = env.renderers.at(-1);
  r.act({ t: "resetData" });
  const d = resetDialog(env);
  assert.ok(d !== null, "the dialog opens after a slow start");
  typeInto(env, d.querySelector("input"), "RESET");
  click(env, d.querySelector("button.danger"));
  assert.ok(w.sent.some((x) => x.t === "resetData" && x.confirm === "RESET"), "the reset is sent");
  // A worker that reported an error but still runs: still a live worker, the dialog opens.
  const c = await voiceChat();
  c.w.fail();
  assert.equal(c.w.terminated, false);
  c.env.renderers.at(-1).act({ t: "resetData" });
  assert.ok(resetDialog(c.env) !== null, "an erroring but live worker may still reset");
});
test("a_worker_failure_while_sending_shows_the_error_on_a_phone_back_too", async () => {
  const N = await import("../build/nav.js");
  const history = fakeHistory();
  const c = await voiceChat({ layout: fakeLayout([N.PHONE_QUERY, N.COARSE_QUERY]), history });
  const { env, w, r } = c;
  await sentAndWaiting(c);
  w.fail();
  assert.equal(phaseOf(env), "error");
  history.userBack();
  history.flush();
  assert.ok(stripOf(env) === null, "a back closes it");
  assert.deepEqual(voiceStates(r).at(-1), IDLE);
  assert.equal(c.h.screen, "pair", "and shows the locked view (the worker was terminated)");
});

test("a_locked_answer_while_sending_offers_send_again", async () => {
  // The worker answers a voice send it drops (final review I1): the strip leaves "sending".
  const c = await voiceChat();
  const { env, w } = c;
  await sentAndWaiting(c);
  w.emit({ t: "attachmentSendFailed", convId: "a", error: "locked", notSaved: false });
  assert.equal(phaseOf(env), "failed");
  assert.deepEqual([...stripOf(env).querySelectorAll("button")].map((b) => b.textContent), ["Discard", "Send"]);
});

test("core_refusals_that_would_come_again_offer_discard_only", async () => {
  // Final review M6: a refusal that will come again is "refused" (Discard only); one that may
  // pass later keeps Send. Every code is classified (VOICE_REFUSAL in voice-controller.ts).
  const P = await import("../build/protocol.js");
  const VC = await import("../build/voice-controller.js");
  // "identity changed": signal-web has no accept-safety-number action, so a retry fails the same
  // until a new message from the contact arrives (final Ruling).
  const persistent = ["not-member", "admins-only", "pending", "ended", "too-large", "nothing to retry",
    "bad conversation id", "message body too long", "empty attachment", "bad reply target", "bad mention", "bad range",
    "bad voice note", "bad dimensions", "identity changed"];
  const transient = ["cancelled", "upload in progress", "retry in progress", "network", "locked", "send failed"];
  assert.deepEqual([...persistent, ...transient].sort(), [...P.ATTACHMENT_SEND_ERRORS].sort(), "every code, once");
  assert.deepEqual(Object.keys(VC.VOICE_REFUSAL).sort(), [...P.ATTACHMENT_SEND_ERRORS].sort());
  for (const error of [...persistent, ...transient]) {
    const c = await voiceChat();
    const { env, w, r } = c;
    const clip = await sentAndWaiting(c);
    w.emit({ t: "attachmentSendFailed", convId: "a", error, notSaved: false });
    const again = transient.includes(error);
    assert.equal(phaseOf(env), again ? "failed" : "refused", error);
    assert.equal(inStrip(env, ".voice-text").textContent, "There was an error with the voice recorder.", error);
    assert.deepEqual([...stripOf(env).querySelectorAll("button")].map((b) => b.textContent),
      again ? ["Discard", "Send"] : ["Discard"], error);
    assert.ok(new Uint8Array(clip).some((x) => x !== 0), `${error}: the clip is kept until Discard`);
    trusted(env, inStrip(env, ".voice-discard"));
    assert.ok(stripOf(env) === null, error);
    assert.ok(new Uint8Array(clip).every((x) => x === 0), `${error}: Discard zero-fills it`);
    assert.deepEqual(voiceStates(r).at(-1), IDLE);
    assert.equal(voiceSends(w).length, 1, error);
  }
});

test("bad_metadata_is_refused_with_discard_only", async () => {
  // Final review M5: a clip whose metadata the protocol refuses (here a zero duration, which
  // the recorder lets through) is never posted: "refused", Discard only.
  for (const over of [{ durationS: 0 }, { durationS: 86_401 }]) {
    const c = await voiceChat();
    const { env, w, r } = c;
    const node = await recording(c);
    vemit(node, { type: "chunk", chunk: new Uint8Array([1, 2, 3, 4]) });
    trusted(env, inStrip(env, ".voice-stop"));
    complete(node, over);
    await vtick();
    const label = JSON.stringify(over);
    assert.equal(phaseOf(env), "preview", label);
    trusted(env, inStrip(env, ".voice-send"));
    assert.equal(phaseOf(env), "refused", label);
    assert.deepEqual([...stripOf(env).querySelectorAll("button")].map((b) => b.textContent), ["Discard"], label);
    assert.deepEqual(voiceSends(w), [], `${label}: nothing posted`);
    trusted(env, inStrip(env, ".voice-discard"));
    assert.ok(stripOf(env) === null);
    assert.deepEqual(voiceStates(r).at(-1), IDLE);
  }
});

test("a_chat_no_longer_known_is_refused_with_discard_only", async () => {
  // Final review M5: the controller's own gate (the shell forgets chats only with the session,
  // so this drives VoiceController with a host whose chat stops being known).
  const VC = await import("../build/voice-controller.js");
  const env = fakeEnv();
  const v = fakeVoice();
  const doc = env.doc;
  let dialog = null;
  let known = true;
  const posts = [];
  const toR = [];
  const host = {
    doc, env: v, now: () => env.clock, objectUrls: { create: () => "blob:shell/1", revoke() {} },
    layout: () => "desktop", openChat: () => "a", known: (id) => known && id === "a", dialogOpen: () => dialog !== null,
    openDialog(el) { dialog = el; doc.body.appendChild(el); },
    closeDialog() { const el = dialog; dialog = null; el?.remove(); if (el) ctl.closed(el); },
    isDialog: (el) => el === dialog, sendBusy: () => false, replyOk: () => true,
    post(cmd) { posts.push(cmd); return true; }, toRenderer(u) { toR.push(u); },
  };
  const ctl = new VC.VoiceController(host);
  ctl.slot({ convId: "a", show: true });
  ctl.refreshMic();
  trusted(env, micOf(env));
  await vtick();
  assert.equal(phaseOf(env), "recording");
  const node = v.nodes.at(-1);
  vemit(node, { type: "chunk", chunk: new Uint8Array([1, 2, 3, 4]) });
  trusted(env, inStrip(env, ".voice-stop"));
  complete(node);
  await vtick();
  assert.equal(phaseOf(env), "preview");
  known = false;
  trusted(env, inStrip(env, ".voice-send"));
  assert.equal(phaseOf(env), "refused");
  assert.deepEqual([...stripOf(env).querySelectorAll("button")].map((b) => b.textContent), ["Discard"]);
  assert.deepEqual(posts, [], "nothing posted");
  trusted(env, inStrip(env, ".voice-discard"));
  assert.ok(stripOf(env) === null);
  assert.deepEqual(toR.at(-1), IDLE);
});

// ---- typing indicators (Task 4) ---------------------------------------------------------------

const TYPER = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

test("shell_forwards_composing_after_desktops_draft_debounce_and_throttle", async (t) => {
  // Final review M4: Desktop's path, per report: `debounce(saveDraft, 100)` (composer.preload
  // L1331, L1682), then, for a non-empty draft, `throttle(bumpTyping, 300)` (conv L555), lodash's
  // with its trailing call. "Empty" goes once after a forwarded "has text".
  const { env, w, r } = await chatsWith("a", "b");
  r.act({ t: "openConversation", id: "a" });
  w.sent.length = 0;
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const pass = (ms) => { env.clock += ms; t.mock.timers.tick(ms); };
  const report = (hasText, convId = "a") => r.act({ t: "composing", convId, hasText });
  const comps = () => w.sent.filter((c) => c.t === "composing");
  const has = { t: "composing", convId: "a", hasText: true };
  env.clock = 1000;
  // A burst of 10 keystrokes 10 ms apart: one "has text", 100 ms after the last (1 090).
  for (let i = 0; i < 10; i++) { report(true); pass(10); }
  pass(89);
  assert.equal(comps().length, 0, "debounced");
  pass(1);
  assert.deepEqual(comps(), [has], "at 1 190");
  // The next draft settles at 1 400, 210 ms after that: lodash's trailing call at 1 490.
  pass(110);
  report(true);
  pass(100);
  assert.equal(comps().length, 1, "throttled");
  pass(89);
  assert.equal(comps().length, 1);
  pass(1);
  assert.deepEqual(comps(), [has, has], "the trailing call");
  // A draft that settles empty: no "has text", and "empty" once.
  pass(1000);
  report(true);
  pass(10);
  report(false);
  pass(100);
  assert.deepEqual(comps().slice(2), [{ t: "composing", convId: "a", hasText: false }]);
  report(false);
  pass(100);
  assert.equal(comps().length, 3, "a second empty is not forwarded");
  // A burst far apart from the last forward goes at its debounce end.
  pass(1000);
  report(true);
  pass(100);
  assert.deepEqual(comps().slice(3), [has]);
  // A known chat that is not open, an unknown one, a malformed one: dropped.
  pass(1000);
  report(true, "b");
  report(true, "attacker-aci");
  r.act({ t: "composing", convId: "a", hasText: "yes" });
  r.act({ t: "composing", convId: "a", hasText: true, sender: TYPER });
  r.act({ t: "composing", convId: "a", hasText: true, rev: 1 });
  r.act({ t: "composing", convId: "a", hasText: true, text: "hi" });
  r.act({ t: "composing", convId: "a", hasText: true, fp: 1 });
  pass(1000);
  assert.equal(comps().length, 4);
  // The chat closes before the debounce ends: nothing (only the open chat is forwarded).
  report(true);
  r.act({ t: "closeConversation" });
  pass(1000);
  assert.equal(comps().length, 4, "closed meanwhile");
  report(true);
  pass(1000);
  assert.equal(comps().length, 4, "no open chat");
  // Another screen: dropped.
  r.act({ t: "openConversation", id: "a" });
  w.emit({ t: "state", state: "link" });
  report(true);
  pass(1000);
  assert.equal(comps().length, 4, "not on the chats screen");
});

test("shell_bounds_composing_to_one_has_text_per_300ms", async (t) => {
  // A renderer's flood (a report every 150 ms, each settling past the 100 ms debounce): at most
  // one "has text" per COMPOSING_MS reaches the worker, and the trailing calls are kept.
  const P = await import("../build/protocol.js");
  const { env, w, r } = await chatsWith("a");
  r.act({ t: "openConversation", id: "a" });
  w.sent.length = 0;
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const times = [];
  for (let ms = 0; ms < 4000; ms += 10) {
    if (ms < 3000 && ms % 150 === 0) r.act({ t: "composing", convId: "a", hasText: true });
    env.clock += 10;
    t.mock.timers.tick(10);
    const n = w.sent.filter((c) => c.t === "composing").length;
    while (times.length < n) times.push(env.clock);
  }
  const gaps = times.slice(1).map((x, i) => x - times[i]);
  assert.ok(gaps.every((g) => g >= P.COMPOSING_MS), `${gaps}`);
  assert.ok(times.length >= 9, `${times.length} forwards`);
});

test("shell_forwards_composing_only_where_a_composer_may_send", async (t) => {
  // A group whose state is not "ok" (an invite, not a member, ended, admins only) has no composer.
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "chats" });
  const g = (id, sendState) => ({ id, kind: "group", title: id, lastTs: 1, unread: 0, autoKeep: false, sendState });
  w.emit({ t: "conversations", items: [g("g:ok", "ok"), g("g:pending", "pending"), g("g:ended", "ended")] });
  t.mock.timers.enable({ apis: ["setTimeout"] });
  for (const id of ["g:pending", "g:ended", "g:ok"]) {
    r.act({ t: "openConversation", id });
    env.clock += 1000;
    r.act({ t: "composing", convId: id, hasText: true });
    t.mock.timers.tick(1000);
  }
  assert.deepEqual(w.sent.filter((c) => c.t === "composing"), [{ t: "composing", convId: "g:ok", hasText: true }]);
});

test("shell_forwards_typing_for_known_chats_only", async () => {
  const { w, r } = await chatsWith("a", "b");
  const typings = () => r.got.filter((u) => u.t === "typing");
  w.emit({ t: "typing", convId: "a", sender: TYPER, on: true });
  w.emit({ t: "typing", convId: "b", sender: TYPER, on: false }); // known, not open: the row shows it
  w.emit({ t: "typing", convId: "attacker-aci", sender: TYPER, on: true });
  w.emit({ t: "typing", convId: "a", sender: "x", on: true }); // malformed
  assert.deepEqual(typings(), [
    { t: "typing", convId: "a", sender: TYPER, on: true },
    { t: "typing", convId: "b", sender: TYPER, on: false },
  ]);
  // It never reaches the notifier as an incoming message would, and the worker gets nothing back.
  assert.deepEqual(w.sent, []);
});

// ---- call notices (Task 6) ---------------------------------------------------------------------

const ringA = { convId: "a", kind: "audio", seq: 1 };
const ringB = { convId: "b", kind: "group", ringerName: "Ann", others: ["Bo"], othersCount: 1, seq: 2 };
const ringingOf = (r) => r.got.filter((u) => u.t === "ringing");

test("decline_passes_only_for_a_ringing_known_chat", async () => {
  // Review Focus 2: a Decline reaches the worker only for a chat of the last ringing list.
  const { notify, w, r } = await notifyChats("granted");
  w.emit({ t: "notifySetting", on: true });
  const declines = () => w.sent.filter((c) => c.t === "declineCall");
  // Nothing rings: refused (a message request's Missed line never rings either).
  r.act({ t: "declineCall", convId: "a" });
  assert.deepEqual(declines(), []);
  // An unknown chat's ring is never forwarded, so its Decline is refused too.
  w.emit({ t: "ringing", calls: [ringA, { convId: "stranger", kind: "audio", seq: 9 }] });
  assert.deepEqual(ringingOf(r).at(-1), { t: "ringing", calls: [ringA] });
  r.act({ t: "declineCall", convId: "stranger" });
  r.act({ t: "declineCall", convId: "b" }); // known, not ringing
  r.act({ t: "declineCall", convId: "a", callId: "7" }); // malformed
  assert.deepEqual(declines(), []);
  r.act({ t: "declineCall", convId: "a" });
  assert.deepEqual(declines(), [{ t: "declineCall", convId: "a" }]);
  // Its ring ended: refused again.
  w.emit({ t: "ringing", calls: [] });
  r.act({ t: "declineCall", convId: "a" });
  assert.equal(declines().length, 1);
  // A fixed failure code for a known chat goes to the renderer; one for an unknown chat does not.
  w.emit({ t: "declineFailed", convId: "a", code: "send failed" });
  w.emit({ t: "declineFailed", convId: "stranger", code: "no call" });
  assert.deepEqual(r.got.filter((u) => u.t === "declineFailed"), [{ t: "declineFailed", convId: "a", code: "send failed" }]);
  // The notifier got the known ids only, and nothing about the ring reached a message path.
  assert.deepEqual(notify.shown.map((x) => x.text), [{ title: "Signal", body: "Incoming call" }]);
  // A ring for a chat the list did not have yet shows once the chat is known.
  w.emit({ t: "ringing", calls: [{ convId: "late", kind: "video", seq: 10 }] });
  assert.deepEqual(ringingOf(r).at(-1).calls, []);
  w.emit(convs("a", "b", "late"));
  assert.deepEqual(ringingOf(r).at(-1).calls, [{ convId: "late", kind: "video", seq: 10 }]);
  r.act({ t: "declineCall", convId: "late" });
  assert.deepEqual(declines().at(-1), { t: "declineCall", convId: "late" });
});

test("lock_while_ringing_clears_the_bar_and_the_notification", async () => {
  // Review Focus 5: a lock while ringing leaves no bar, marker or notification and sends nothing.
  for (const end of ["locking", "pair", "unlinked"]) {
    const { notify, w, r, env } = await notifyChats("granted");
    w.emit({ t: "notifySetting", on: true });
    w.emit({ t: "ringing", calls: [ringA, ringB] });
    assert.deepEqual(ringingOf(r), [{ t: "ringing", calls: [ringA, ringB] }]);
    assert.equal(notify.shown.length, 1);
    if (end === "locking") w.emit({ t: "locking" });
    else if (end === "pair") w.emit({ t: "state", state: "pair" });
    else w.emit({ t: "unlinked" });
    assert.deepEqual(ringingOf(r).at(-1), { t: "ringing", calls: [] }, end);
    assert.ok(notify.shown[0].closed, end + ": the notification closed");
    // Nothing went to the worker for the ring, and a Decline of the old session is refused.
    r.act({ t: "declineCall", convId: "a" });
    env.renderers.at(-1).act({ t: "declineCall", convId: "a" });
    assert.deepEqual(w.sent.filter((c) => c.t === "declineCall"), [], end);
    // The next session starts with nothing ringing.
    w.emit({ t: "state", state: "chats" });
    w.emit(convs("a", "b"));
    const fresh = env.renderers.at(-1);
    fresh.act({ t: "declineCall", convId: "a" });
    assert.deepEqual(w.sent.filter((c) => c.t === "declineCall"), [], end);
    assert.deepEqual(ringingOf(fresh).filter((u) => u.calls.length > 0), [], end);
  }
});

test("rings_reach_the_renderer_on_the_chats_screen_only", async () => {
  const env = fakeEnv();
  await S.startShell(env);
  const [w] = env.workers;
  const [r] = env.renderers;
  w.emit({ t: "state", state: "link" });
  w.emit({ t: "ringing", calls: [ringA] });
  assert.deepEqual(ringingOf(r), [], "not on the link screen");
  // The same session's chats screen shows it once its chat is known.
  w.emit({ t: "state", state: "chats" });
  assert.deepEqual(ringingOf(r), []);
  w.emit(convs("a", "b"));
  assert.deepEqual(ringingOf(r), [{ t: "ringing", calls: [ringA] }]);
  // Malformed lists are dropped; the same list is not repeated.
  w.emit({ t: "ringing", calls: [ringB, ringB] });
  w.emit({ t: "ringing", calls: [{ ...ringB, callId: "1" }] });
  w.emit({ t: "ringing", calls: [ringA] });
  w.emit(convs("a", "b"));
  assert.deepEqual(ringingOf(r), [{ t: "ringing", calls: [ringA] }]);
  w.emit({ t: "ringing", calls: [ringB] });
  assert.deepEqual(ringingOf(r).at(-1), { t: "ringing", calls: [ringB] });
  // Final review M3: the same chat's next ring (a new number, the same view) is a change and
  // goes on, so the renderer can re-enable that chat's Decline; it raises no second notification.
  const n = ringingOf(r).length;
  w.emit({ t: "ringing", calls: [{ ...ringB, seq: 3 }] });
  assert.equal(ringingOf(r).length, n + 1);
  assert.deepEqual(ringingOf(r).at(-1), { t: "ringing", calls: [{ ...ringB, seq: 3 }] });
  // A ring without its number is refused at the boundary.
  w.emit({ t: "ringing", calls: [{ convId: "a", kind: "audio" }] });
  assert.equal(ringingOf(r).length, n + 1);
});

test("the_same_chats_next_ring_is_no_new_notification", async () => {
  const { notify, w, r } = await notifyChats("granted");
  w.emit({ t: "notifySetting", on: true });
  w.emit({ t: "ringing", calls: [ringA] });
  w.emit({ t: "ringing", calls: [{ ...ringA, seq: 5 }] });
  assert.deepEqual(ringingOf(r).at(-1), { t: "ringing", calls: [{ ...ringA, seq: 5 }] });
  assert.equal(notify.shown.length, 1);
});

test("pin_actions_only_for_known_chats_on_the_chats_screen", async () => {
  const { LIMITS } = await import("../build/protocol.js");
  const { w, r } = await chatsWith("a", "b");
  const pins = () => w.sent.filter((c) => c.t === "pinChat" || c.t === "unpinChat");
  r.act({ t: "pinChat", convId: "a" });
  r.act({ t: "unpinChat", convId: "b" });
  assert.deepEqual(pins(), [{ t: "pinChat", convId: "a" }, { t: "unpinChat", convId: "b" }]);
  // A chat the renderer was never given, and malformed actions: nothing.
  r.act({ t: "pinChat", convId: "stranger" });
  r.act({ t: "unpinChat", convId: "stranger" });
  r.act({ t: "pinChat", convId: "a", pinned: true });
  r.act({ t: "pinChat" });
  r.act({ t: "unpinChat", convId: "x".repeat(LIMITS.id + 1) });
  assert.equal(pins().length, 2);
  // pinFailed: to the renderer for a known chat only, exactly as sent.
  w.emit({ t: "pinFailed", convId: "a", pinned: true, code: "full" });
  w.emit({ t: "pinFailed", convId: "stranger", pinned: false, code: "failed" });
  w.emit({ t: "pinFailed", convId: "b", pinned: false, code: "busy" });
  assert.deepEqual(r.got.filter((u) => u.t === "pinFailed"), [{ t: "pinFailed", convId: "a", pinned: true, code: "full" }]);
  // pinDone (final review 9): the same, a known chat only, exactly as sent.
  w.emit({ t: "pinDone", convId: "b" });
  w.emit({ t: "pinDone", convId: "stranger" });
  w.emit({ t: "pinDone", convId: "a", pinned: true });
  assert.deepEqual(r.got.filter((u) => u.t === "pinDone"), [{ t: "pinDone", convId: "b" }]);
  // Off the chats screen: neither way.
  w.emit({ t: "state", state: "link" });
  r.act({ t: "pinChat", convId: "a" });
  w.emit({ t: "pinFailed", convId: "a", pinned: true, code: "locked" });
  w.emit({ t: "pinDone", convId: "a" });
  assert.equal(pins().length, 2);
  assert.equal(r.got.filter((u) => u.t === "pinFailed").length, 1);
  assert.equal(r.got.filter((u) => u.t === "pinDone").length, 1);
});
