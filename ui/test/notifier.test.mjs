// SPDX-License-Identifier: AGPL-3.0-only
import { test } from "node:test";
import assert from "node:assert/strict";
import { Notifier, browserNotifyEnv, NOTIFY_WINDOW_MS } from "../build/notifier.js";

const T0 = 1_000_000;

function fakeEnv({ perm = "granted" } = {}) {
  const env = {
    perm, isHidden: true, t: T0, shown: [], focused: 0, timers: [],
    permission: () => env.perm,
    request: async () => env.perm,
    show(onClick) {
      const n = { onClick, closed: false, close() { n.closed = true; } };
      env.shown.push(n);
      return n;
    },
    hidden: () => env.isHidden,
    focus: () => { env.focused++; },
    now: () => env.t,
    setTimer(fn, ms) {
      const tm = { fn, at: env.t + ms, cleared: false, fired: false };
      env.timers.push(tm);
      return tm;
    },
    clearTimer(tm) { tm.cleared = true; },
    advance(ms) {
      env.t += ms;
      for (const tm of [...env.timers]) {
        if (!tm.cleared && !tm.fired && tm.at <= env.t) { tm.fired = true; tm.fn(); }
      }
    },
    open: () => env.shown.filter((n) => !n.closed),
    live: () => env.timers.filter((tm) => !tm.cleared && !tm.fired),
  };
  return env;
}

let seq = 0;
const msg = (convId, { outgoing = false, ts = T0, id } = {}) => ({
  id: id ?? "m" + (++seq), convId, sender: "s", ts, body: "secret text", outgoing, status: outgoing ? "sent" : "received",
  attachments: [],
});

function setup(opts) {
  const env = fakeEnv(opts);
  let clicked = [];
  const n = new Notifier(env, () => clicked.push(n.clickedChat()));
  n.setEnabled(true);
  return { env, n, clicks: () => clicked };
}

test("incoming_live_message_with_hidden_tab_notifies", () => {
  // Review Focus 5: the tab is hidden, even the open chat notifies.
  const { env, n } = setup();
  n.onMessages("c1", [msg("c1")], true, "c1", false);
  assert.equal(env.shown.length, 1);
});

test("visible_open_chat_does_not_notify", () => {
  // Review Focus 5: the open chat is on screen.
  const { env, n } = setup();
  env.isHidden = false;
  n.onMessages("c1", [msg("c1")], true, "c1", false);
  assert.equal(env.shown.length, 0);
});

test("other_chat_visible_notifies", () => {
  const { env, n } = setup();
  env.isHidden = false;
  n.onMessages("c2", [msg("c2")], true, "c1", false);
  assert.equal(env.shown.length, 1);
  const none = setup();
  none.env.isHidden = false;
  none.n.onMessages("c2", [msg("c2")], true, null, false); // the chat list: no chat open
  assert.equal(none.env.shown.length, 1);
});

test("outgoing_older_page_and_history_never_notify", () => {
  // Review Focus 1: a large import, older pages and our own messages notify nothing.
  const { env, n } = setup();
  const many = Array.from({ length: 5000 }, () => msg("c1"));
  n.onMessages("c1", many, true, null, true); // history import running
  for (let i = 0; i < 50; i++) n.onMessages("c1", [msg("c1")], true, null, true);
  n.onMessages("c1", many.slice(0, 100).map((m) => ({ ...m, id: m.id + "x" })), false, null, false); // older page
  n.onMessages("c1", [msg("c1", { outgoing: true })], true, null, false); // own, incl. sync transcripts
  n.onMessages("c1", [], true, null, false);
  assert.equal(env.shown.length, 0);
  assert.equal(env.live().length, 0, "no window opened either");
  // A message seen in an older page, later updated live (a keep, an edit): no notification.
  const seen = msg("c1");
  n.onMessages("c1", [seen], false, null, false);
  n.onMessages("c1", [seen], true, null, false);
  // An update to an old message (a media load or keep of history): too old, no notification.
  n.onMessages("c1", [msg("c1", { ts: T0 - 24 * 3600_000 })], true, null, false);
  assert.equal(env.shown.length, 0);
  // Mixed: one incoming among outgoing counts.
  n.onMessages("c1", [msg("c1", { outgoing: true }), msg("c1")], true, null, false);
  assert.equal(env.shown.length, 1);
});

test("an_updated_message_notifies_once", () => {
  const { env, n } = setup();
  const m = msg("c1");
  n.onMessages("c1", [m], true, null, false);
  env.advance(NOTIFY_WINDOW_MS);
  n.onMessages("c1", [{ ...m, attachments: [] }], true, null, false); // its messageUpdated (kept)
  env.advance(NOTIFY_WINDOW_MS);
  assert.equal(env.shown.length, 1);
});

test("burst_shows_one_then_one_after_window", () => {
  // Review Focus 2: 20 messages in 2 s.
  const { env, n } = setup();
  assert.equal(NOTIFY_WINDOW_MS, 5000);
  for (let i = 0; i < 20; i++) {
    n.onMessages("c" + (i % 3), [msg("c" + (i % 3))], true, null, false);
    env.advance(100);
  }
  assert.equal(env.shown.length, 1, "exactly one at once");
  env.advance(NOTIFY_WINDOW_MS - 2000 - 1);
  assert.equal(env.shown.length, 1, "nothing before the window ends");
  env.advance(1);
  assert.equal(env.shown.length, 2, "one trailing replacement");
  assert.ok(env.shown[0].closed, "the first was closed: they never stack");
  assert.equal(env.open().length, 1);
  env.advance(NOTIFY_WINDOW_MS * 3);
  assert.equal(env.shown.length, 2, "nothing pending: no more");
  assert.equal(env.live().length, 0);
  // A quiet message after the windows: shown at once.
  n.onMessages("c1", [msg("c1")], true, null, false);
  assert.equal(env.shown.length, 3);
});

test("fixed_content_only", () => {
  const made = [];
  class FakeNotification {
    static permission = "granted";
    static requestPermission() { return Promise.resolve("denied"); }
    constructor(title, options) {
      this.title = title;
      this.options = options;
      this.closed = false;
      made.push(this);
    }
    close() { this.closed = true; }
  }
  let focused = 0;
  const env = browserNotifyEnv({
    Notification: FakeNotification, doc: { visibilityState: "hidden" }, win: { focus: () => { focused++; } },
  });
  assert.equal(env.permission(), "granted");
  let clicked = 0;
  const h = env.show(() => { clicked++; });
  assert.equal(made.length, 1);
  assert.equal(made[0].title, "Signal");
  assert.deepEqual(made[0].options, { body: "New message", tag: "signal-web", silent: false });
  assert.deepEqual(Object.keys(made[0].options).sort(), ["body", "silent", "tag"], "no data, icon, image or anything else");
  made[0].onclick();
  assert.equal(clicked, 1);
  h.close();
  assert.ok(made[0].closed);
  assert.equal(env.hidden(), true);
  env.focus();
  assert.equal(focused, 1);

  // Through the Notifier: a message's text, sender and ids never reach the notification.
  const n = new Notifier(env);
  n.setEnabled(true);
  n.onMessages("aci:secret-id", [msg("aci:secret-id", { ts: Date.now() })], true, null, false); // the real clock
  assert.equal(made.length, 2);
  assert.equal(made[1].title, "Signal");
  assert.deepEqual(made[1].options, { body: "New message", tag: "signal-web", silent: false });
  n.clear();

  // No Notification API at all: unsupported, and nothing is shown.
  const none = browserNotifyEnv({ Notification: undefined, doc: { visibilityState: "visible" }, win: { focus() {} } });
  assert.equal(none.permission(), "unsupported");
  assert.equal(none.hidden(), false);
  // A constructor that throws (e.g. no service worker on Android): nothing escapes.
  class Throwing { static permission = "granted"; constructor() { throw new TypeError("Illegal constructor"); } }
  const thr = browserNotifyEnv({ Notification: Throwing, doc: { visibilityState: "hidden" }, win: { focus() {} } });
  assert.doesNotThrow(() => thr.show(() => {}).close());
});

test("browser_request_maps_results", async () => {
  const mk = (r) => browserNotifyEnv({
    Notification: Object.assign(function FakeNotification() {}, { permission: "default", requestPermission: r }),
    doc: { visibilityState: "visible" }, win: { focus() {} },
  });
  assert.equal(await mk(() => Promise.resolve("granted")).request(), "granted");
  assert.equal(await mk(() => Promise.resolve("denied")).request(), "denied");
  assert.equal(await mk(() => Promise.resolve("weird")).request(), "default");
  assert.equal(await mk(() => undefined).request(), "default", "an old callback-only API");
  await assert.rejects(mk(() => Promise.reject(new Error("no gesture"))).request());
  await assert.rejects(mk(() => { throw new Error("no gesture"); }).request());
  const none = browserNotifyEnv({ Notification: undefined, doc: { visibilityState: "visible" }, win: { focus() {} } });
  await assert.rejects(none.request());
});

test("click_focuses_and_reports_latest_chat", () => {
  const { env, n, clicks } = setup();
  n.onMessages("c1", [msg("c1")], true, null, false);
  n.onMessages("c2", [msg("c2")], true, null, false); // inside the window: pending
  env.shown[0].onClick();
  assert.equal(env.focused, 1);
  assert.ok(env.shown[0].closed);
  assert.deepEqual(clicks(), ["c2"], "the latest notified chat");
  assert.equal(n.clickedChat(), null, "forgotten once opened");
  // A second click on the same notification opens nothing more.
  env.shown[0].onClick();
  assert.deepEqual(clicks(), ["c2"]);
});

test("clear_closes_and_forgets", () => {
  // Review Focus 3: a lock while one is shown.
  const { env, n, clicks } = setup();
  n.onMessages("c1", [msg("c1")], true, null, false);
  n.onMessages("c2", [msg("c2")], true, null, false); // pending
  n.clear();
  assert.ok(env.shown[0].closed);
  assert.equal(n.clickedChat(), null);
  assert.equal(env.live().length, 0, "the timer is cancelled");
  env.advance(NOTIFY_WINDOW_MS * 2);
  assert.equal(env.shown.length, 1, "no trailing notification after clear");
  // Stale click (after the next unlock): nothing.
  n.setEnabled(true);
  env.shown[0].onClick();
  assert.equal(env.focused, 0);
  assert.deepEqual(clicks(), []);
  // Stopped until the setting is reported again.
  n.clear();
  n.onMessages("c1", [msg("c1")], true, null, false);
  assert.equal(env.shown.length, 1);
  n.setEnabled(true);
  n.onMessages("c1", [msg("c1")], true, null, false);
  assert.equal(env.shown.length, 2);
});

test("disabled_never_notifies", () => {
  const env = fakeEnv();
  const n = new Notifier(env);
  n.onMessages("c1", [msg("c1")], true, null, false); // off by default
  n.setEnabled(true);
  n.setEnabled(false);
  n.onMessages("c1", [msg("c1")], true, null, false);
  assert.equal(env.shown.length, 0);
  // On, but the browser permission is not granted (revoked meanwhile): nothing.
  const d = setup({ perm: "denied" });
  d.n.onMessages("c1", [msg("c1")], true, null, false);
  assert.equal(d.env.shown.length, 0);
  // Turned off while one is shown and one pending: closed, nothing follows.
  const s = setup();
  s.n.onMessages("c1", [msg("c1")], true, null, false);
  s.n.onMessages("c1", [msg("c1")], true, null, false);
  s.n.setEnabled(false);
  s.env.advance(NOTIFY_WINDOW_MS);
  assert.ok(s.env.shown[0].closed);
  assert.equal(s.env.shown.length, 1);
});
