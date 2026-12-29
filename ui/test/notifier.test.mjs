// SPDX-License-Identifier: AGPL-3.0-only
import { test } from "node:test";
import assert from "node:assert/strict";
import { Notifier, browserNotifyEnv, NOTIFY_WINDOW_MS, NOTIFY_TITLE, NOTIFY_BODY, CALL_TEXT, CALL_TAG, NOTIFY_TAG } from "../build/notifier.js";

const FIXED = { title: NOTIFY_TITLE, body: NOTIFY_BODY };

const T0 = 1_000_000;

function fakeEnv({ perm = "granted" } = {}) {
  const env = {
    perm, isHidden: true, t: T0, shown: [], focused: 0, timers: [],
    permission: () => env.perm,
    request: async () => env.perm,
    show(text, onClick, call = false) {
      const n = { text: { ...text }, onClick, call, closed: false, close() { n.closed = true; } };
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

function setup(opts) {
  const env = fakeEnv(opts);
  const clicked = [];
  let failed = 0;
  const n = new Notifier(env, () => clicked.push(n.clickedChat()), () => { failed++; });
  n.setEnabled(true);
  n.restrict("message"); // the shell reports the setting; these tests hand over texts as allowed
  return { env, n, clicks: () => clicked, failed: () => failed };
}

test("incoming_live_message_with_hidden_tab_notifies", () => {
  // Review Focus 5: the tab is hidden, even the open chat notifies.
  const { env, n } = setup();
  n.onIncoming("c1", "c1", false);
  assert.equal(env.shown.length, 1);
});

test("visible_open_chat_does_not_notify", () => {
  // Review Focus 5: the open chat is on screen.
  const { env, n } = setup();
  env.isHidden = false;
  n.onIncoming("c1", "c1", false);
  assert.equal(env.shown.length, 0);
});

test("other_chat_visible_notifies", () => {
  const { env, n } = setup();
  env.isHidden = false;
  n.onIncoming("c2", "c1", false);
  assert.equal(env.shown.length, 1);
  const none = setup();
  none.env.isHidden = false;
  none.n.onIncoming("c2", null, false); // the chat list: no chat open
  assert.equal(none.env.shown.length, 1);
});

test("history_never_notifies", () => {
  // Review Focus 1: nothing while an import runs.
  const { env, n } = setup();
  for (let i = 0; i < 5000; i++) n.onIncoming("c1", null, true);
  assert.equal(env.shown.length, 0);
  assert.equal(env.live().length, 0, "no window opened either");
  n.onIncoming("c1", null, false);
  assert.equal(env.shown.length, 1);
});

test("burst_shows_one_then_one_after_window", () => {
  // Review Focus 2: 20 messages in 2 s.
  const { env, n } = setup();
  assert.equal(NOTIFY_WINDOW_MS, 5000);
  for (let i = 0; i < 20; i++) {
    n.onIncoming("c" + (i % 3), null, false);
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
  n.onIncoming("c1", null, false);
  assert.equal(env.shown.length, 3);
});

test("a_failed_show_is_reported_once", () => {
  // e.g. Android Chrome, whose constructor throws outside a service worker.
  const { env, n, failed } = setup();
  env.show = () => null;
  n.onIncoming("c1", null, false);
  assert.equal(failed(), 1);
  env.advance(NOTIFY_WINDOW_MS);
  n.onIncoming("c1", null, false);
  n.onIncoming("c2", null, false);
  env.advance(NOTIFY_WINDOW_MS * 2);
  assert.equal(failed(), 1, "once per session");
  n.clear();
  n.setEnabled(true);
  n.onIncoming("c1", null, false);
  assert.equal(failed(), 2, "again after the next unlock");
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
  const h = env.show(FIXED, () => { clicked++; });
  assert.equal(made.length, 1);
  assert.equal(made[0].title, "Signal");
  assert.deepEqual(made[0].options, { body: "New Message", tag: "signal-web", silent: false });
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
  n.onIncoming("aci:secret-id", null, false);
  assert.equal(made.length, 2);
  assert.equal(made[1].title, "Signal");
  assert.deepEqual(made[1].options, { body: "New Message", tag: "signal-web", silent: false });
  n.clear();

  // No Notification API at all: unsupported, and nothing is shown.
  const none = browserNotifyEnv({ Notification: undefined, doc: { visibilityState: "visible" }, win: { focus() {} } });
  assert.equal(none.permission(), "unsupported");
  assert.equal(none.hidden(), false);
  // A constructor that throws (e.g. no service worker on Android): nothing escapes.
  class Throwing { static permission = "granted"; constructor() { throw new TypeError("Illegal constructor"); } }
  const thr = browserNotifyEnv({ Notification: Throwing, doc: { visibilityState: "hidden" }, win: { focus() {} } });
  assert.equal(thr.show(FIXED, () => {}), null, "reported as a failure");
  assert.equal(none.show(FIXED, () => {}), null);
});

test("browser_request_maps_results", async () => {
  const mk = (r) => browserNotifyEnv({
    Notification: Object.assign(function FakeNotification() {}, { permission: "default", requestPermission: r }),
    doc: { visibilityState: "visible" }, win: { focus() {} },
  });
  assert.equal(await mk(() => Promise.resolve("granted")).request(), "granted");
  assert.equal(await mk(() => Promise.resolve("denied")).request(), "denied");
  assert.equal(await mk(() => Promise.resolve("weird")).request(), "default");
  await assert.rejects(mk(() => Promise.reject(new Error("no gesture"))).request());
  await assert.rejects(mk(() => { throw new Error("no gesture"); }).request());
  const none = browserNotifyEnv({ Notification: undefined, doc: { visibilityState: "visible" }, win: { focus() {} } });
  await assert.rejects(none.request());
});

test("browser_request_takes_the_callback_or_the_promise_whichever_is_first", async () => {
  const mk = (r) => browserNotifyEnv({
    Notification: Object.assign(function FakeNotification() {}, { permission: "default", requestPermission: r }),
    doc: { visibilityState: "visible" }, win: { focus() {} },
  });
  // The old Safari form: only the callback, no promise.
  assert.equal(await mk((cb) => { setTimeout(() => cb("granted"), 0); return undefined; }).request(), "granted");
  assert.equal(await mk((cb) => { cb("denied"); }).request(), "denied");
  // Both: the first answer wins, the second changes nothing.
  assert.equal(await mk((cb) => { cb("denied"); return Promise.resolve("granted"); }).request(), "denied");
  assert.equal(await mk((cb) => { setTimeout(() => cb("denied"), 5); return Promise.resolve("granted"); }).request(), "granted");
  // The callback answered first: a later rejection of the promise is ignored.
  assert.equal(await mk((cb) => { cb("granted"); return Promise.reject(new Error("late")); }).request(), "granted");
  // Neither ever answers: the promise stays pending (the shell times it out).
  const r = await Promise.race([mk(() => undefined).request(), new Promise((res) => setTimeout(() => res("pending"), 20))]);
  assert.equal(r, "pending");
});

test("click_focuses_and_reports_latest_chat", () => {
  const { env, n, clicks } = setup();
  n.onIncoming("c1", null, false);
  n.onIncoming("c2", null, false); // inside the window: pending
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
  n.onIncoming("c1", null, false);
  n.onIncoming("c2", null, false); // pending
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
  n.onIncoming("c1", null, false);
  assert.equal(env.shown.length, 1);
  n.setEnabled(true);
  n.onIncoming("c1", null, false);
  assert.equal(env.shown.length, 2);
});

test("disabled_never_notifies", () => {
  const env = fakeEnv();
  const n = new Notifier(env);
  n.onIncoming("c1", null, false); // off by default
  n.setEnabled(true);
  n.setEnabled(false);
  n.onIncoming("c1", null, false);
  assert.equal(env.shown.length, 0);
  // On, but the browser permission is not granted (revoked meanwhile): nothing.
  const d = setup({ perm: "denied" });
  d.n.onIncoming("c1", null, false);
  assert.equal(d.env.shown.length, 0);
  // Turned off while one is shown and one pending: closed, nothing follows.
  const s = setup();
  s.n.onIncoming("c1", null, false);
  s.n.onIncoming("c1", null, false);
  s.n.setEnabled(false);
  s.env.advance(NOTIFY_WINDOW_MS);
  assert.ok(s.env.shown[0].closed);
  assert.equal(s.env.shown.length, 1);
});

test("the_trailing_notification_respects_the_open_chat", () => {
  // M1: at the window's end, a pending message of the chat now open and visible is not shown.
  const env = fakeEnv();
  let open = null;
  const n = new Notifier(env, () => {}, () => {}, () => open);
  n.setEnabled(true);
  n.onIncoming("c1", null, false);
  n.onIncoming("c2", null, false); // pending
  open = "c2";
  env.isHidden = false; // the user came back and opened it
  env.advance(NOTIFY_WINDOW_MS);
  assert.equal(env.shown.length, 1, "no trailing notification for the chat on screen");
  // No window runs now: the next one (another chat for the renderer) shows at once; then
  // with the tab hidden the trailing one shows.
  n.onIncoming("c2", null, false);
  env.isHidden = true;
  n.onIncoming("c2", "c2", false); // pending
  assert.equal(env.shown.length, 2);
  n.onIncoming("c2", "c2", false);
  env.advance(NOTIFY_WINDOW_MS);
  assert.equal(env.shown.length, 3);
  // Visible, but another chat open: shown.
  n.onIncoming("c1", "c2", false);
  env.isHidden = false;
  env.advance(NOTIFY_WINDOW_MS);
  assert.equal(env.shown.length, 4);
});

test("a_failure_handler_that_disables_leaves_no_window", () => {
  const env = fakeEnv();
  env.show = () => null;
  let n;
  n = new Notifier(env, () => {}, () => n.setEnabled(false));
  n.setEnabled(true);
  n.onIncoming("c1", null, false);
  assert.equal(env.live().length, 0);
});

// ---- Task 4: what a notification shows (facts 6.13) ---------------------------------------

test("default_is_no_name_or_content", () => {
  // No text given (the default setting): the fixed text, as before.
  const { env, n } = setup();
  n.onIncoming("c1", null, false, "a.1");
  assert.deepEqual(env.shown[0].text, FIXED);
});

test("name_and_content_shows_text_per_desktop_rules", () => {
  // The text the shell hands over is shown as given; a burst shows the latest one after the
  // window, as Desktop's single slot does.
  const { env, n } = setup();
  n.onIncoming("c1", null, false, "a.1", { title: "Bob", body: "hi" });
  assert.deepEqual(env.shown[0].text, { title: "Bob", body: "hi" });
  n.onIncoming("c2", null, false, "a.2", { title: "Kai in Team", body: "one" });
  n.onIncoming("c2", null, false, "a.3", { title: "Kai in Team", body: "two" });
  env.advance(NOTIFY_WINDOW_MS);
  assert.deepEqual(env.shown[1].text, { title: "Kai in Team", body: "two" });
  // Text then none (the setting changed): the fixed text.
  env.advance(NOTIFY_WINDOW_MS);
  n.onIncoming("c1", null, false, "a.4");
  assert.deepEqual(env.shown[2].text, FIXED);
});

test("setting_persists_in_vault_and_clears_on_lock", () => {
  // A lock (clear) drops a pending text: nothing of it is ever shown later.
  const { env, n } = setup();
  n.onIncoming("c1", null, false, "a.1", { title: "Bob", body: "first" });
  n.onIncoming("c1", null, false, "a.2", { title: "Bob", body: "pending secret" });
  n.clear();
  n.setEnabled(true);
  env.advance(NOTIFY_WINDOW_MS * 2);
  assert.equal(env.shown.length, 1);
  assert.ok(env.shown.every((x) => x.text.body !== "pending secret"));
});

test("a_deleted_message_takes_its_notification_back", () => {
  // Desktop removes a message's notification when it is deleted for everyone
  // (deleteForEveryone.preload.ts L114-115, notificationService.removeBy).
  const { env, n, clicks } = setup();
  n.onIncoming("c1", null, false, "a.1", { title: "Bob", body: "oops" });
  n.forget("a.9"); // another message: nothing
  assert.ok(!env.shown[0].closed);
  n.forget("a.1");
  assert.ok(env.shown[0].closed, "closed");
  env.shown[0].onClick();
  assert.deepEqual(clicks(), [], "a closed one opens nothing");
  // Pending: dropped, the earlier one stays.
  env.advance(NOTIFY_WINDOW_MS);
  n.onIncoming("c1", null, false, "a.2", { title: "Bob", body: "kept" });
  n.onIncoming("c1", null, false, "a.3", { title: "Bob", body: "deleted" });
  n.forget("a.3");
  env.advance(NOTIFY_WINDOW_MS);
  assert.equal(env.shown.length, 2, "no trailing notification for the deleted one");
  assert.ok(!env.shown[1].closed);
  assert.ok(env.shown.every((x) => x.text.body !== "deleted"));
});

test("browser_shows_the_given_text_only", () => {
  const made = [];
  class FakeNotification {
    static permission = "granted";
    constructor(title, options) { this.title = title; this.options = options; made.push(this); }
    close() {}
  }
  const env = browserNotifyEnv({ Notification: FakeNotification, doc: { visibilityState: "hidden" }, win: { focus() {} } });
  env.show({ title: "Bob in Team", body: "hi @Kai" }, () => {});
  assert.equal(made[0].title, "Bob in Team");
  assert.deepEqual(made[0].options, { body: "hi @Kai", tag: "signal-web", silent: false });
});

test("the_setting_applies_when_shown_not_when_stored", () => {
  const { env, n } = setup();
  n.restrict("message");
  n.onIncoming("c1", null, false, "a.1", { title: "Bob", body: "shown" });
  n.onIncoming("c1", null, false, "a.2", { title: "Bob", body: "pending secret" });
  n.restrict("name");
  assert.ok(env.shown[0].closed, "showed a body the setting no longer allows");
  env.advance(NOTIFY_WINDOW_MS);
  assert.deepEqual(env.shown[1].text, { title: "Bob", body: NOTIFY_BODY });
  // A wider setting later never brings the text back.
  n.onIncoming("c1", null, false, "a.3", { title: "Bob", body: "x" });
  n.restrict("message");
  env.advance(NOTIFY_WINDOW_MS);
  assert.deepEqual(env.shown[2].text, { title: "Bob", body: NOTIFY_BODY });
  // The fixed text stays open on any change; count closes a named one.
  n.restrict("count");
  assert.ok(env.shown[2].closed);
  n.onIncoming("c1", null, false, "a.4", { title: "Bob", body: "y" });
  env.advance(NOTIFY_WINDOW_MS);
  assert.deepEqual(env.shown.at(-1).text, FIXED);
  n.restrict("name");
  assert.ok(!env.shown.at(-1).closed);
  // Not set (or cleared): "count".
  n.clear();
  n.setEnabled(true);
  env.advance(NOTIFY_WINDOW_MS);
  n.onIncoming("c1", null, false, "a.5", { title: "Bob", body: "z" });
  assert.deepEqual(env.shown.at(-1).text, FIXED);
});

test("switching_notifications_off_and_on_keeps_the_content_setting", () => {
  const { env, n } = setup(); // "message"
  n.setEnabled(false);
  n.setEnabled(true);
  n.onIncoming("c1", null, false, "a.1", { title: "Bob", body: "hi" });
  assert.deepEqual(env.shown[0].text, { title: "Bob", body: "hi" }, "the setting is the session's, not the switch's");
});

test("a_removed_chat_takes_its_notifications_back", () => {
  const { env, n } = setup();
  n.onIncoming("c1", null, false, "a.1");
  n.onIncoming("c2", null, false, "b.1"); // pending behind the window
  n.forgetChat("c9"); // another chat: nothing
  assert.equal(env.open().length, 1);
  n.forgetChat("c1"); // the shown one closes; c2's still comes
  assert.equal(env.open().length, 0);
  env.advance(NOTIFY_WINDOW_MS);
  assert.equal(env.shown.length, 2);
  assert.equal(n.clickedChat(), "c2");
  n.onIncoming("c2", null, false, "b.2"); // pending again
  n.forgetChat("c2"); // both the shown and the pending one go
  assert.equal(env.open().length, 0);
  assert.equal(n.clickedChat(), null);
  env.advance(NOTIFY_WINDOW_MS);
  assert.equal(env.shown.length, 2, "nothing trails");
});

// ---- call notices (Task 6) ---------------------------------------------------------------------

test("a_call_notification_is_always_anonymous", () => {
  // Review Focus 5: "Signal" / "Incoming call" under its own tag at every content level, only
  // while the page is hidden; never delayed by the message window, never replaced by a message.
  assert.deepEqual(CALL_TEXT, { title: "Signal", body: "Incoming call" });
  assert.ok(Object.isFrozen(CALL_TEXT));
  assert.equal(CALL_TAG, "signal-web-call");
  assert.notEqual(CALL_TAG, NOTIFY_TAG);
  for (const level of ["count", "name", "message"]) {
    const { env, n } = setup();
    n.restrict(level);
    n.setCalls(["aci:secret"]);
    assert.equal(env.shown.length, 1, level);
    assert.deepEqual(env.shown[0].text, CALL_TEXT, level);
    assert.equal(env.shown[0].call, true, "the call tag, not the message one");
  }
  // None while the page is visible (Desktop: none while its window is active), and that ring
  // is not raised later either: only a ring new since the last list.
  {
    const { env, n } = setup();
    env.isHidden = false;
    n.setCalls(["a"]);
    assert.equal(env.shown.length, 0, "visible: none");
    env.isHidden = true;
    n.setCalls(["a"]);
    assert.equal(env.shown.length, 0, "the same ring: none");
    n.setCalls(["a", "b"]);
    assert.equal(env.shown.length, 1, "a new ring: one");
    n.setCalls(["a", "b"]);
    n.setCalls(["b"]);
    assert.equal(env.shown.length, 1, "nothing new: none");
    assert.equal(env.open().length, 1, "it stays while a ring is left");
    n.setCalls([]);
    assert.equal(env.open().length, 0, "setCalls([]) closes it");
    n.setCalls(["b"]);
    assert.equal(env.shown.length, 2, "after the list emptied, a ring is new again");
  }
  // A message window in progress does not delay it; a message does not replace it, nor it a message.
  {
    const { env, n } = setup();
    n.onIncoming("m1", null, false, "m1.1", { title: "Ann", body: "hi" });
    n.onIncoming("m1", null, false, "m1.2", { title: "Ann", body: "again" }); // pending in the window
    n.setCalls(["c1"]);
    assert.equal(env.shown.length, 2, "shown at once");
    assert.deepEqual(env.shown[1].text, CALL_TEXT);
    assert.ok(!env.shown[0].closed, "the message notification stays");
    env.advance(NOTIFY_WINDOW_MS);
    assert.equal(env.shown.length, 3, "the trailing message notification");
    assert.ok(!env.shown[1].closed, "a message does not replace the call notification");
    assert.equal(env.shown[2].call, false);
    // A second new ring replaces the call one only.
    n.setCalls(["c1", "c2"]);
    assert.ok(env.shown[1].closed && !env.shown[2].closed);
    assert.equal(env.open().filter((x) => x.call).length, 1, "one call notification at a time");
    // Forgetting messages and chats leaves it.
    n.forget("m1.2");
    n.forgetChat("m1");
    assert.equal(env.open().filter((x) => x.call).length, 1);
  }
  // Off, no permission: none. Off or clear() close it.
  {
    const { env, n } = setup({ perm: "denied" });
    n.setCalls(["a"]);
    assert.equal(env.shown.length, 0, "no permission");
    const off = setup();
    off.n.setEnabled(false);
    off.n.setCalls(["a"]);
    assert.equal(off.env.shown.length, 0, "off");
    const on = setup();
    on.n.setCalls(["a"]);
    on.n.setEnabled(false);
    assert.equal(on.env.open().length, 0, "switching off closes it");
    const locked = setup();
    locked.n.setCalls(["a"]);
    locked.n.clear();
    assert.equal(locked.env.open().length, 0, "a lock closes it");
  }
  // Its click opens the newest ringing chat, as a message notification opens its chat.
  {
    const { env, n, clicks } = setup();
    n.onIncoming("m1", null, false);
    n.setCalls(["a", "b"]);
    env.shown[1].onClick();
    assert.deepEqual(clicks(), ["b"]);
    assert.equal(env.focused, 1);
    assert.ok(env.shown[1].closed);
    assert.equal(n.clickedChat(), "m1", "the message notification's chat is kept");
    env.shown[1].onClick();
    assert.deepEqual(clicks(), ["b"], "a closed one does nothing");
    const stale = setup();
    stale.n.setCalls(["a"]);
    const old = stale.env.shown[0];
    stale.n.clear();
    stale.n.setEnabled(true);
    old.onClick();
    assert.deepEqual(stale.clicks(), [], "an earlier session's does nothing");
  }
  // A failed show is reported as a message's is (once per session).
  {
    const { env, n, failed } = setup();
    env.show = () => null;
    n.setCalls(["a"]);
    n.onIncoming("m", null, false);
    assert.equal(failed(), 1);
  }
  // The browser's: title and body only, its own tag, silent (no ringtone or call sound).
  const made = [];
  class FakeNotification {
    static permission = "granted";
    static requestPermission() { return Promise.resolve("granted"); }
    constructor(title, options) { this.title = title; this.options = options; made.push(this); }
    close() {}
  }
  const benv = browserNotifyEnv({ Notification: FakeNotification, doc: { visibilityState: "hidden" }, win: { focus() {} } });
  const bn = new Notifier(benv);
  bn.setEnabled(true);
  bn.restrict("message");
  bn.setCalls(["aci:secret-id"]);
  assert.equal(made.length, 1);
  assert.equal(made[0].title, "Signal");
  assert.deepEqual(made[0].options, { body: "Incoming call", tag: "signal-web-call", silent: true });
  bn.onIncoming("aci:x", null, false);
  assert.deepEqual(made[1].options, { body: "New Message", tag: "signal-web", silent: false });
});

test("a_call_notification_click_opens_the_ring_that_raised_it", () => {
  // Fix round 1 (M2): Desktop's notifyForCall opens the notified ring's chat. A ring that is
  // new but not last (a chat that became known later, inserted in ring order) is the one.
  const { env, n, clicks } = setup();
  n.setCalls(["a"]);
  n.setCalls(["late", "a"]);
  assert.equal(env.shown.length, 2);
  env.shown[1].onClick();
  assert.deepEqual(clicks(), ["late"]);
  // Several new at once: the newest of them (the last new one in ring order).
  const two = setup();
  two.n.setCalls(["a"]);
  two.n.setCalls(["x", "a", "y"]);
  two.env.shown[1].onClick();
  assert.deepEqual(two.clicks(), ["y"]);
});
