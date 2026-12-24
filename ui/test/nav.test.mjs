// SPDX-License-Identifier: AGPL-3.0-only
// The shell's layout detection (ui/src/nav.ts): phone, tablet or desktop and touch, from the
// spec's three media queries of the top window.
import { test, before } from "node:test";
import assert from "node:assert/strict";

let N;
before(async () => { N = await import("../build/nav.js"); });

test("layout_of_follows_the_spec_queries", () => {
  const { layoutOf, PHONE_QUERY, TABLET_QUERY, COARSE_QUERY } = N;
  const m = (on) => (q) => on.includes(q);
  assert.deepEqual(layoutOf(m([PHONE_QUERY, COARSE_QUERY])), { mode: "phone", touch: true });
  assert.deepEqual(layoutOf(m([PHONE_QUERY])), { mode: "phone", touch: false }); // narrow desktop window
  assert.deepEqual(layoutOf(m([TABLET_QUERY, COARSE_QUERY])), { mode: "tablet", touch: true });
  assert.deepEqual(layoutOf(m([COARSE_QUERY])), { mode: "desktop", touch: false }); // coarse with hover
  assert.deepEqual(layoutOf(m([])), { mode: "desktop", touch: false });
  // The phone query wins over the tablet one (they cannot both match in a browser).
  assert.deepEqual(layoutOf(m([PHONE_QUERY, TABLET_QUERY, COARSE_QUERY])), { mode: "phone", touch: true });
  assert.equal(PHONE_QUERY, "(max-width: 600px)");
  assert.equal(TABLET_QUERY, "(min-width: 600.02px) and (pointer: coarse) and (hover: none)");
  assert.equal(COARSE_QUERY, "(pointer: coarse)");
});

test("desktop_layout_env_never_matches", () => {
  const { DESKTOP_LAYOUT_ENV, layoutOf, PHONE_QUERY, TABLET_QUERY, COARSE_QUERY } = N;
  for (const q of [PHONE_QUERY, TABLET_QUERY, COARSE_QUERY]) assert.equal(DESKTOP_LAYOUT_ENV.matches(q), false);
  assert.deepEqual(layoutOf((q) => DESKTOP_LAYOUT_ENV.matches(q)), { mode: "desktop", touch: false });
  DESKTOP_LAYOUT_ENV.onChange(() => assert.fail("never fires"));
});

test("browser_layout_env_listens_to_each_query", () => {
  const { browserLayoutEnv, PHONE_QUERY, TABLET_QUERY, COARSE_QUERY } = N;
  const lists = new Map();
  const win = {
    matchMedia(q) {
      if (!lists.has(q)) {
        const l = { matches: false, fns: [], addEventListener(type, fn) { assert.equal(type, "change"); l.fns.push(fn); } };
        lists.set(q, l);
      }
      return lists.get(q);
    },
  };
  const env = browserLayoutEnv(win);
  let fired = 0;
  env.onChange(() => { fired++; });
  assert.deepEqual([...lists.keys()].sort(), [COARSE_QUERY, PHONE_QUERY, TABLET_QUERY].sort());
  assert.equal(env.matches(PHONE_QUERY), false);
  lists.get(PHONE_QUERY).matches = true;
  assert.equal(env.matches(PHONE_QUERY), true, "reads the live list");
  for (const q of [PHONE_QUERY, TABLET_QUERY, COARSE_QUERY]) for (const fn of lists.get(q).fns) fn();
  assert.equal(fired, 3, "a change of any of the three queries");
});

test("browser_layout_env_on_change_returns_an_unsubscribe", () => {
  const { browserLayoutEnv, DESKTOP_LAYOUT_ENV } = N;
  const lists = new Map();
  const win = {
    matchMedia(q) {
      if (!lists.has(q)) {
        const l = {
          matches: false, fns: new Set(),
          addEventListener(type, fn) { assert.equal(type, "change"); l.fns.add(fn); },
          removeEventListener(type, fn) { assert.equal(type, "change"); l.fns.delete(fn); },
        };
        lists.set(q, l);
      }
      return lists.get(q);
    },
  };
  const env = browserLayoutEnv(win);
  let fired = 0;
  const off = env.onChange(() => { fired++; });
  assert.equal(typeof off, "function");
  off();
  for (const l of lists.values()) assert.equal(l.fns.size, 0, "every listener removed");
  for (const l of lists.values()) for (const fn of l.fns) fn();
  assert.equal(fired, 0);
  assert.equal(typeof DESKTOP_LAYOUT_ENV.onChange(() => {}), "function");
});

// ---- NavHistory: the shell-owned back chain --------------------------------------------------

/**
 * A fake HistoryEnv: the session history as an array of states and an index. go() and a user
 * back are traversals queued as in a browser, applied on flush(), each firing onPop with a
 * clone of the state landed on (none when it would leave the page: `left` counts those).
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
    userForward() { h.queued.push(1); },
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
    navs: () => h.states.slice(0, h.index + 1).map((s) => s?.nav),
  };
  return h;
}

function navWith() {
  const h = fakeHistory();
  const levels = [];
  let dialogBacks = 0;
  const nav = new N.NavHistory(h, (l) => levels.push(l), () => { dialogBacks++; });
  nav.start();
  return { h, nav, levels, dialogBacks: () => dialogBacks };
}

const STATE = /^\{"nav":"(base|chat|viewer|sheet|dialog)","n":\d+\}$/;

test("push_back_and_user_back_walk_the_levels", () => {
  const { h, nav, levels } = navWith();
  assert.equal(h.states.length, 1);
  assert.equal(h.states[0].nav, "base", "start replaces the page's entry by the base");
  assert.deepEqual(nav.levels(), ["base"]);
  nav.push("chat");
  nav.push("viewer");
  nav.push("sheet");
  assert.deepEqual(h.navs(), ["base", "chat", "viewer", "sheet"]);
  assert.deepEqual(nav.levels(), ["base", "chat", "viewer", "sheet"]);
  const ns = h.states.map((s) => s.n);
  assert.deepEqual(ns, [0, 1, 2, 3].map((i) => ns[0] + i), "a counter per page load");
  for (const s of h.states) assert.match(JSON.stringify(s), STATE, "only { nav, n }");
  h.userBack();
  h.flush();
  assert.deepEqual(levels, ["viewer"]);
  assert.deepEqual(nav.levels(), ["base", "chat", "viewer"]);
  h.userBack();
  h.userBack();
  h.flush();
  assert.deepEqual(levels, ["viewer", "chat", "list"]);
  assert.deepEqual(nav.levels(), ["base"]);
  assert.equal(h.index, 0);
  assert.deepEqual(h.gos, [], "a user back makes no go()");
  // The renderer's own back (its ✕): one go(-1), answered without onLevel.
  nav.push("chat");
  nav.back();
  assert.deepEqual(nav.levels(), ["base"], "popped at once");
  h.flush();
  assert.deepEqual(h.gos, [-1]);
  assert.equal(h.index, 0);
  assert.deepEqual(levels, ["viewer", "chat", "list"], "its answer is no user back");
  // Nothing to pop: no go().
  nav.back();
  h.flush();
  assert.deepEqual(h.gos, [-1]);
});

test("pushes_must_rise_in_rank", () => {
  const { h, nav } = navWith();
  nav.push("viewer");
  nav.push("sheet");
  assert.deepEqual(nav.levels(), ["base", "viewer", "sheet"], "a level may skip one below it");
  nav.push("viewer");
  nav.push("sheet");
  nav.push("chat");
  assert.deepEqual(nav.levels(), ["base", "viewer", "sheet"], "refused: not above the top");
  assert.equal(h.pushes.length, 2);
  nav.back();
  nav.back();
  h.flush();
  nav.push("chat");
  nav.push("chat");
  assert.deepEqual(nav.levels(), ["base", "chat"], "a second chat adds no entry");
  assert.equal(h.pushes.length, 3);
});

test("back_during_a_renderer_back_in_flight_settles_one_level_per_press", () => {
  // Review Focus 1, both orders of the two traversals.
  for (const userFirst of [false, true]) {
    const { h, nav, levels } = navWith();
    nav.push("chat");
    nav.push("sheet");
    if (userFirst) h.userBack();
    nav.back(); // the sheet was closed by its own button
    if (!userFirst) h.userBack(); // and the system back before the popstate came
    h.flush();
    assert.deepEqual(nav.levels(), ["base"], `userFirst=${userFirst}`);
    assert.deepEqual(levels, ["list"], "one level per press: the chat closes, nothing reopens");
    assert.equal(h.index, 0);
    assert.equal(h.left, 0, "never leaves the app early");
    assert.deepEqual(h.gos, [-1], "no further go()");
    h.flush();
    assert.deepEqual(h.gos, [-1]);
  }
  // A fast double back with nothing in flight: one level each.
  const { h, nav, levels } = navWith();
  nav.push("chat");
  nav.push("viewer");
  h.userBack();
  h.userBack();
  h.flush();
  assert.deepEqual(levels, ["chat", "list"]);
  assert.deepEqual(nav.levels(), ["base"]);
  assert.equal(h.left, 0);
});

test("pushes_queue_behind_an_unanswered_back", () => {
  const { h, nav } = navWith();
  nav.push("chat");
  nav.push("sheet");
  nav.back();
  nav.push("viewer");
  assert.equal(h.pushes.length, 2, "not pushed while the go(-1) is unanswered");
  assert.deepEqual(nav.levels(), ["base", "chat"]);
  h.flush();
  assert.deepEqual(h.navs(), ["base", "chat", "viewer"], "pushed after the popstate, at the right place");
  assert.deepEqual(nav.levels(), ["base", "chat", "viewer"]);
  assert.equal(h.states.length, 3, "the popped entry was replaced");
});

test("dialog_entry_cancels_on_back_and_defers_renderer_calls", () => {
  const { h, nav, levels, dialogBacks } = navWith();
  nav.push("chat");
  nav.pushDialog();
  assert.deepEqual(h.navs(), ["base", "chat", "dialog"]);
  nav.back(); // the renderer closed its chat under the dialog: queued
  nav.push("sheet"); // queued too
  assert.deepEqual(nav.levels(), ["base", "chat", "dialog"]);
  assert.deepEqual(h.gos, []);
  h.userBack();
  h.flush();
  assert.equal(dialogBacks(), 1, "the dialog's cancel, once");
  assert.deepEqual(levels, [], "no renderer level was dropped by the user");
  // The queued back ran, then (after its popstate) the queued push.
  assert.deepEqual(h.gos, [-1]);
  assert.deepEqual(h.navs(), ["base", "sheet"]);
  assert.deepEqual(nav.levels(), ["base", "sheet"]);
  // A dialog closed by its own buttons: go(-1), no onDialogBack.
  nav.pushDialog();
  nav.closeDialog();
  assert.deepEqual(nav.levels(), ["base", "sheet"]);
  h.flush();
  assert.equal(dialogBacks(), 1);
  assert.deepEqual(h.navs(), ["base", "sheet"]);
  // A renderer back queued behind a dialog closed by its button: the close is not stuck behind it.
  nav.pushDialog();
  nav.back();
  nav.closeDialog();
  h.flush();
  assert.deepEqual(nav.levels(), ["base"], "the dialog's entry, then the sheet's");
  assert.deepEqual(h.navs(), ["base"]);
  assert.equal(dialogBacks(), 1);
  nav.push("sheet");
  h.flush();
  // closeDialog without a dialog entry (desktop, or collapsed meanwhile): nothing.
  nav.closeDialog();
  h.flush();
  assert.deepEqual(h.gos, [-1, -1, -1, -1]);
  // A user back two entries at once over a dialog: one cancel, the renderer told its level.
  nav.pushDialog();
  h.queued.push(-2);
  h.flush();
  assert.equal(dialogBacks(), 2);
  assert.deepEqual(levels, ["list"]);
  assert.deepEqual(nav.levels(), ["base"]);
});

test("collapse_returns_to_the_base_entry_without_onLevel", () => {
  const { h, nav, levels, dialogBacks } = navWith();
  nav.push("chat");
  nav.push("viewer");
  nav.pushDialog();
  nav.collapse();
  assert.deepEqual(nav.levels(), ["base"]);
  assert.deepEqual(h.gos, [-3]);
  nav.push("chat"); // queued behind the collapse
  h.flush();
  assert.deepEqual(levels, []);
  assert.equal(dialogBacks(), 0);
  assert.deepEqual(h.navs(), ["base", "chat"], "the queued push ran after the collapse");
  // Collapse clears what was queued.
  nav.back();
  nav.push("viewer");
  nav.collapse();
  h.flush();
  assert.deepEqual(nav.levels(), ["base"]);
  assert.deepEqual(h.navs(), ["base"]);
  assert.deepEqual(levels, []);
  // At the base already: no go().
  const before = h.gos.length;
  nav.collapse();
  h.flush();
  assert.equal(h.gos.length, before);
  // A user back after a collapse leaves the page.
  h.userBack();
  h.flush();
  assert.equal(h.left, 1);
});

test("stale_or_forward_entry_never_reopens_a_chat", () => {
  // Review Focus 3: a forward step onto a popped entry, or a state from before a reload.
  for (const stale of [{ nav: "chat", n: 999 }, { nav: "chat" }, "x", null, { nav: "chat", n: 2, id: "c" }]) {
    const { h, nav, levels } = navWith();
    nav.push("chat");
    const replaces = h.replaces.length;
    h.fn(stale);
    assert.deepEqual(levels, ["list"], JSON.stringify(stale));
    assert.deepEqual(nav.levels(), ["base"]);
    assert.equal(h.replaces.length, replaces + 1, "replaced by a base state");
    assert.equal(h.replaces.at(-1).nav, "base");
    assert.match(JSON.stringify(h.replaces.at(-1)), STATE);
    assert.ok(!h.pushes.concat(h.replaces.slice(0, -1)).some((x) => x.n === h.replaces.at(-1).n), "a fresh counter value");
  }
  // After a back, a forward lands on the popped chat entry: the list stays.
  const { h, nav, levels } = navWith();
  nav.push("chat");
  h.userBack();
  h.flush();
  assert.deepEqual(levels, ["list"]);
  h.userForward();
  h.flush();
  assert.deepEqual(levels, ["list"], "no navLevel but list, nothing reopens");
  assert.deepEqual(nav.levels(), ["base"]);
  assert.equal(h.state().nav, "base", "the forward entry became a base");
  // The original base is unknown now too (one extra back): still only the list.
  h.userBack();
  h.flush();
  assert.deepEqual(levels, ["list"], "no renderer entry dropped: no onLevel");
  assert.deepEqual(nav.levels(), ["base"]);
  // A dialog entry from the stale drop goes with its cancel.
  const d = navWith();
  d.nav.pushDialog();
  d.h.fn({ nav: "dialog", n: 77 });
  assert.equal(d.dialogBacks(), 1);
  assert.deepEqual(d.levels, []);
});

test("browser_history_env_never_passes_a_url", () => {
  const calls = [];
  let listener = null;
  const win = {
    history: {
      state: { nav: "base", n: 1 },
      pushState: (...a) => calls.push(["push", ...a]),
      replaceState: (...a) => calls.push(["replace", ...a]),
      go: (d) => calls.push(["go", d]),
    },
    addEventListener: (type, fn) => { assert.equal(type, "popstate"); listener = fn; },
  };
  const env = N.browserHistoryEnv(win);
  assert.deepEqual(env.state(), { nav: "base", n: 1 });
  env.push({ nav: "chat", n: 2 });
  env.replace({ nav: "base", n: 3 });
  env.go(-1);
  assert.deepEqual(calls, [["push", { nav: "chat", n: 2 }, ""], ["replace", { nav: "base", n: 3 }, ""], ["go", -1]]);
  const got = [];
  env.onPop((s) => got.push(s));
  listener({ state: { nav: "viewer", n: 4 } });
  assert.deepEqual(got, [{ nav: "viewer", n: 4 }]);
});

// ---- fix round 1 -----------------------------------------------------------------------------

/**
 * A fake history that silently drops every call after `limit` (as Chrome's flooding guard
 * does): a dropped push changes nothing, a dropped go() never traverses. `badGo` counts the
 * traversals that would have gone below the page's first entry (leaving the app).
 */
function throttledHistory(limit) {
  const h = fakeHistory();
  let calls = 0;
  const ok = () => ++calls <= limit;
  const push = h.push, replace = h.replace, go = h.go;
  h.push = (s) => { if (ok()) push(s); };
  h.replace = (s) => { if (ok()) replace(s); };
  h.go = (d) => { h.issued = (h.issued ?? 0) + 1; if (ok()) go(d); };
  return h;
}

test("dropped_history_calls_never_go_past_the_held_entries", () => {
  for (let limit = 0; limit < 24; limit++) {
    const h = throttledHistory(limit);
    const levels = [];
    const nav = new N.NavHistory(h, (l) => levels.push(l), () => {});
    nav.start();
    const ops = [() => nav.push("chat"), () => nav.push("viewer"), () => nav.push("sheet"), () => nav.back(),
      () => nav.back(), () => nav.pushDialog(), () => nav.closeDialog(), () => nav.push("viewer"), () => nav.back()];
    for (let round = 0; round < 3; round++) {
      for (const op of ops) { op(); h.flush(); }
    }
    nav.push("chat");
    nav.push("viewer");
    h.flush();
    // The model never holds an entry the browser does not.
    assert.ok(nav.levels().length - 1 <= h.index, `limit ${limit}: model ${nav.levels()} at index ${h.index}`);
    nav.collapse(); // the lock
    h.flush();
    assert.equal(h.left, 0, `limit ${limit}: a lock never leaves the app`);
    // A user back from wherever the browser is stays in the app until the page's first entry.
    for (let i = h.index; i > 0; i--) { h.userBack(); h.flush(); }
    assert.equal(h.left, 0, `limit ${limit}`);
  }
});

test("a_push_counts_only_if_the_browser_took_it", () => {
  const h = fakeHistory();
  const nav = new N.NavHistory(h, () => {}, () => {});
  nav.start();
  const push = h.push;
  h.push = () => {}; // dropped silently
  nav.push("chat");
  assert.deepEqual(nav.levels(), ["base"]);
  nav.back();
  nav.collapse();
  h.flush();
  assert.deepEqual(h.gos, [], "nothing to go back over");
  h.push = push;
  nav.push("chat");
  assert.deepEqual(nav.levels(), ["base", "chat"]);
});

test("the_queue_is_capped_and_keeps_dialog_ops", () => {
  const { h, nav } = navWith();
  nav.push("chat");
  nav.pushDialog();
  for (let i = 0; i < 50; i++) { nav.push("viewer"); nav.back(); }
  assert.ok(nav.queued() <= N.NAV_QUEUE_MAX, `queued ${nav.queued()}`);
  assert.equal(N.NAV_QUEUE_MAX, 8);
  nav.back(); // the newest renderer op is kept, the oldest go
  nav.closeDialog();
  h.flush();
  assert.equal(nav.levels().includes("dialog"), false, "the dialog's close is never dropped");
  // With a go() unanswered, a flood keeps the dialog ops too.
  const x = navWith();
  x.nav.push("chat");
  x.nav.back();
  x.nav.pushDialog();
  for (let i = 0; i < 50; i++) x.nav.push("sheet");
  x.nav.closeDialog();
  assert.ok(x.nav.queued() <= N.NAV_QUEUE_MAX);
  x.h.flush();
  assert.equal(x.nav.levels().includes("dialog"), false);
  assert.deepEqual(x.h.navs().filter((n) => n === "dialog"), []);
});

test("drain_runs_a_dialog_op_past_a_blocked_renderer_op", () => {
  const { h, nav, levels } = navWith();
  nav.push("chat");
  nav.push("viewer");
  nav.back(); // the viewer closed itself: go(-1) unanswered
  nav.pushDialog(); // a dialog opens,
  nav.back(); // the renderer closes its chat under it,
  nav.closeDialog(); // the dialog is closed: all before the popstate
  h.flush();
  assert.deepEqual(nav.levels(), ["base"]);
  assert.deepEqual(h.navs(), ["base"]);
  assert.equal(nav.queued(), 0);
  assert.deepEqual(levels, []);
});

test("collapse_waits_for_outstanding_answers", () => {
  const { h, nav } = navWith();
  nav.push("chat");
  nav.push("viewer");
  nav.push("sheet");
  nav.back();
  nav.collapse();
  assert.deepEqual(h.gos, [-1], "the collapse waits for the back's answer");
  h.flush();
  assert.deepEqual(h.gos, [-1, -2]);
  assert.equal(h.index, 0);
  assert.equal(h.left, 0);
  assert.deepEqual(nav.levels(), ["base"]);
  // A user back after the collapse was asked for but before its go(): settled from where it lands.
  const x = navWith();
  x.nav.push("chat");
  x.nav.push("viewer");
  x.nav.back();
  x.nav.collapse();
  x.h.flush();
  x.h.userBack();
  x.h.flush();
  assert.equal(x.h.left, 1, "at the base: a back leaves, as it should");
  assert.deepEqual(x.nav.levels(), ["base"]);
});

test("counter_starts_at_a_random_base_so_entries_from_before_a_reload_never_match", () => {
  const a = navWith();
  const b = navWith();
  const n0 = a.h.states[0].n;
  assert.ok(Number.isSafeInteger(n0) && n0 >= 0 && n0 < 2 ** 31);
  assert.notEqual(n0, b.h.states[0].n, "a random base per page load");
  a.nav.push("chat");
  assert.equal(a.h.states[1].n, n0 + 1, "then a counter");
  // A reload: the old load's entries stay in the session history.
  const h = fakeHistory();
  const old = new N.NavHistory(h, () => {}, () => {});
  old.start();
  old.push("chat");
  old.push("viewer");
  const levels = [];
  const nav = new N.NavHistory(h, (l) => levels.push(l), () => {});
  nav.start();
  nav.push("chat");
  // The long-press history menu: two entries back, onto the old load's chat entry.
  h.queued.push(-2);
  h.flush();
  assert.deepEqual(levels, ["list"], "unknown: the list, not 'back to chat'");
  assert.deepEqual(nav.levels(), ["base"]);
  assert.equal(h.state().nav, "base");
});
