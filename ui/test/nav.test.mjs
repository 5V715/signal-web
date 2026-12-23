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
