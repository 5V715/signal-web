// SPDX-License-Identifier: AGPL-3.0-only
import test from "node:test";
import assert from "node:assert/strict";
import { acquireConnectionLock } from "../lock.mjs";

function fakeLocks() {
  const held = new Set();
  const calls = [];
  return {
    calls,
    async request(name, opts, cb) {
      calls.push([name, opts]);
      if (opts.ifAvailable && held.has(name)) return cb(null);
      held.add(name);
      try { return await cb({ name }); } finally { held.delete(name); }
    },
  };
}

test("second_tab_does_not_get_lock", async () => {
  const locks = fakeLocks();
  assert.equal(await acquireConnectionLock(() => {}, locks), true);
  assert.equal(await acquireConnectionLock(() => {}, locks), false);
  assert.deepEqual(locks.calls[0], ["signal-web-connection", { ifAvailable: true }]);
});

test("lock_unsupported_returns_false", async () => {
  assert.equal(await acquireConnectionLock(() => {}, undefined), false);
});

test("onLost_called_if_lock_request_settles", async () => {
  let lost = 0;
  const locks = {
    // A lock that gets released/stolen: request settles after the callback was granted.
    request: async (n, o, cb) => { cb({}); },
  };
  assert.equal(await acquireConnectionLock(() => { lost++; }, locks), true);
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(lost, 1);
});
