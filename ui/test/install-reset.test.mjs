// SPDX-License-Identifier: AGPL-3.0-only
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  clearInstall, browserInstallStore, RELEASE_CACHE_PREFIX, SW_META_DB, INSTALL_LOCK,
} from "../build/install-reset.js";
import * as release from "../../web/release.mjs";

/**
 * A fake InstallStore that logs every call in order. `fail` switches:
 * unregister: "false" | "reject"; deleteCache: Set of names that reject; deleteCacheFalse: Set of names that resolve false;
 * deleteDatabase: true = reject.
 */
function fakeStore({ regs = 2, keys = ["release-6", "release-7", "other", "releases"], fail = {}, lock } = {}) {
  const log = [];
  const store = {
    async registrations() {
      return Array.from({ length: regs }, () => ({
        async unregister() {
          log.push("unregister");
          if (fail.unregister === "reject") throw new Error("unregister failed");
          return fail.unregister !== "false";
        },
      }));
    },
    async cacheKeys() { log.push("keys"); return keys; },
    async deleteCache(name) {
      log.push(`deleteCache:${name}`);
      if (fail.deleteCache?.has(name)) throw new Error("delete failed");
      return !fail.deleteCacheFalse?.has(name);
    },
    async deleteDatabase(name) {
      log.push(`deleteDatabase:${name}`);
      if (fail.deleteDatabase) throw new Error("idb failed");
    },
    withInstallLock: lock ?? (async (fn) => {
      log.push("lock");
      try { return await fn(); } finally { log.push("unlock"); }
    }),
  };
  return { store, log };
}

test("names_match_the_service_worker", async () => {
  assert.equal(RELEASE_CACHE_PREFIX, release.RELEASE_CACHE_PREFIX);
  assert.equal(INSTALL_LOCK, release.INSTALL_LOCK);
  let opened = null;
  const fakeIdb = {
    open(name) {
      opened = name;
      const r = { error: new Error("no idb") };
      queueMicrotask(() => r.onerror?.());
      return r;
    },
  };
  await release.idbMeta(fakeIdb).get().catch(() => {});
  assert.equal(opened, SW_META_DB);
});

test("unregisters_first_then_clears_release_caches_and_meta_under_the_install_lock", async () => {
  const { store, log } = fakeStore();
  assert.equal(await clearInstall(store), true);
  assert.deepEqual(log, ["unregister", "unregister", "lock", "keys", "deleteCache:release-6", "deleteCache:release-7",
    "deleteDatabase:sw-meta", "unlock"]);
});

test("an_unregister_failure_touches_nothing_else", async () => {
  for (const mode of ["false", "reject"]) {
    const { store, log } = fakeStore({ fail: { unregister: mode } });
    assert.equal(await clearInstall(store), false, mode);
    assert.ok(!log.some((e) => e === "lock" || e === "keys" || e.startsWith("deleteCache:") || e.startsWith("deleteDatabase:")),
      `${mode}: ${JSON.stringify(log)}`);
  }
});

test("a_proceed_that_turns_false_stops_before_the_next_unregister_and_touches_nothing", async () => {
  {
    // False as soon as the registrations are known: nothing is unregistered, no lock is taken.
    const { store, log } = fakeStore();
    assert.equal(await clearInstall(store, () => false), false);
    assert.deepEqual(log, []);
  }
  {
    // False after the first unregister (an alert came): the second is not unregistered.
    const { store, log } = fakeStore();
    let calls = 0;
    const proceed = () => { calls++; return !log.includes("unregister"); };
    assert.equal(await clearInstall(store, proceed), false);
    assert.deepEqual(log, ["unregister"]);
    assert.ok(calls >= 2, "checked after registrations() and before each unregister");
  }
  {
    // Absent: always proceeds (as before).
    const { store } = fakeStore();
    assert.equal(await clearInstall(store), true);
  }
});

test("a_later_failure_still_tries_the_rest_and_reports_false", async () => {
  {
    const { store, log } = fakeStore({ fail: { deleteCache: new Set(["release-6"]) } });
    assert.equal(await clearInstall(store), false);
    assert.ok(log.includes("deleteCache:release-7"), JSON.stringify(log));
    assert.ok(log.includes("deleteDatabase:sw-meta"), JSON.stringify(log));
  }
  {
    const { store } = fakeStore({ fail: { deleteDatabase: true } });
    assert.equal(await clearInstall(store), false);
  }
});

test("a_cache_that_is_already_gone_is_not_a_failure", async () => {
  const { store, log } = fakeStore({ fail: { deleteCacheFalse: new Set(["release-6"]) } });
  assert.equal(await clearInstall(store), true);
  assert.ok(log.includes("deleteCache:release-7") && log.includes("deleteDatabase:sw-meta"), JSON.stringify(log));
});

test("waits_for_a_running_install", async () => {
  let release_;
  const held = new Promise((r) => { release_ = r; });
  const { store, log } = fakeStore({
    lock: async (fn) => {
      log.push("lock-wait");
      await held;
      log.push("lock");
      try { return await fn(); } finally { log.push("unlock"); }
    },
  });
  const p = clearInstall(store);
  for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
  // Unregistered already (no lock needed); nothing is deleted while the install holds the lock.
  assert.ok(log.includes("unregister") && log.includes("lock-wait"), JSON.stringify(log));
  assert.ok(!log.some((e) => e === "keys" || e.startsWith("deleteCache:") || e.startsWith("deleteDatabase:")), JSON.stringify(log));
  release_();
  assert.equal(await p, true);
  assert.ok(log.lastIndexOf("unregister") < log.indexOf("lock") && log.indexOf("lock") < log.indexOf("keys"), JSON.stringify(log));
});

test("an_install_job_that_unregister_waits_for_can_take_the_lock", async () => {
  // As in the browser: unregister() waits for a running install job, whose install event asks for
  // INSTALL_LOCK. Holding the lock across unregister would stall both until the browser gives up.
  let held = Promise.resolve();
  const mutex = (fn) => {
    const run = held.then(() => fn());
    held = run.catch(() => {});
    return run;
  };
  let installDone;
  const installJob = new Promise((r) => { installDone = r; });
  const log = [];
  const store = {
    async registrations() {
      // The install event asks for the lock just as the reset starts.
      void mutex(async () => { log.push("install"); }).then(() => installDone());
      return [{ async unregister() { await installJob; log.push("unregister"); return true; } }];
    },
    async cacheKeys() { log.push("keys"); return ["release-1"]; },
    async deleteCache(name) { log.push(`deleteCache:${name}`); return true; },
    async deleteDatabase(name) { log.push(`deleteDatabase:${name}`); },
    withInstallLock: (fn) => mutex(async () => { log.push("lock"); return fn(); }),
  };
  let timer;
  const stalled = new Promise((r) => { timer = setTimeout(() => r("stalled"), 500); });
  const result = await Promise.race([clearInstall(store), stalled]);
  clearTimeout(timer);
  assert.equal(result, true, JSON.stringify(log));
  assert.deepEqual(log, ["install", "unregister", "lock", "keys", "deleteCache:release-1", "deleteDatabase:sw-meta"]);
});

test("never_rejects", async () => {
  const { store } = fakeStore({ lock: () => { throw new Error("locks broken"); } });
  assert.equal(await clearInstall(store), false);
  const { store: s2 } = fakeStore({ lock: async () => { throw new Error("rejected"); } });
  assert.equal(await clearInstall(s2), false);
  const { store: s3 } = fakeStore();
  s3.registrations = async () => { throw new Error("no registrations"); };
  assert.equal(await clearInstall(s3), false);
});

/** A fake IDBOpenDBRequest-like request that fires the given events in order on the next ticks. */
function fakeRequest(events) {
  const r = { error: new Error("idb error") };
  (async () => {
    for (const ev of events) {
      await new Promise((res) => setImmediate(res));
      r[`on${ev}`]?.({ type: ev });
    }
  })();
  return r;
}

function fakeGlobals({ dbEvents = ["success"] } = {}) {
  const calls = [];
  const g = {
    serviceWorker: {
      async getRegistrations() {
        calls.push("getRegistrations");
        return [{ async unregister() { calls.push("unregister"); return true; } }];
      },
    },
    caches: {
      async keys() { calls.push("keys"); return ["release-1", "keep"]; },
      async delete(n) { calls.push(`delete:${n}`); return true; },
    },
    indexedDB: {
      deleteDatabase(n) { calls.push(`deleteDatabase:${n}`); return fakeRequest(dbEvents); },
    },
    locks: {
      async request(name, fn) { calls.push(`lock:${name}`); return fn(); },
    },
  };
  return { g, calls };
}

test("browser_store_uses_the_page_apis", async () => {
  {
    const { g, calls } = fakeGlobals();
    assert.equal(await clearInstall(browserInstallStore(g)), true);
    assert.deepEqual(calls, ["getRegistrations", "unregister", `lock:${INSTALL_LOCK}`, "keys", "delete:release-1",
      "deleteDatabase:sw-meta"]);
  }
  {
    // "blocked" only waits: resolves after the later success, not on blocked.
    const { g } = fakeGlobals();
    let req;
    g.indexedDB = { deleteDatabase() { req = { error: null }; return req; } };
    let done = false;
    const p = browserInstallStore(g).deleteDatabase("sw-meta").then(() => { done = true; });
    req.onblocked?.({ type: "blocked" });
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    assert.equal(done, false, "not resolved by blocked");
    req.onsuccess({ type: "success" });
    await p;
    assert.equal(done, true);
  }
  {
    const { g } = fakeGlobals({ dbEvents: ["error"] });
    await assert.rejects(browserInstallStore(g).deleteDatabase("sw-meta"), /idb error/, "carries req.error");
  }
  {
    // req.error null: the fallback error is used.
    const { g } = fakeGlobals();
    g.indexedDB = { deleteDatabase() { const r = fakeRequest(["error"]); r.error = null; return r; } };
    await assert.rejects(browserInstallStore(g).deleteDatabase("sw-meta"), /deleteDatabase failed/);
  }
  {
    const { g, calls } = fakeGlobals();
    g.locks = undefined;
    assert.equal(await browserInstallStore(g).withInstallLock(async () => 7), 7);
    assert.ok(!calls.some((c) => c.startsWith("lock:")));
  }
  {
    const { g, calls } = fakeGlobals();
    g.serviceWorker = undefined;
    assert.equal(await clearInstall(browserInstallStore(g)), false);
    assert.ok(!calls.includes("keys") && !calls.some((c) => c.startsWith("deleteDatabase:")), JSON.stringify(calls));
  }
  {
    const { g } = fakeGlobals();
    g.caches = undefined;
    await assert.rejects(browserInstallStore(g).cacheKeys());
    await assert.rejects(browserInstallStore(g).deleteCache("release-1"));
    g.indexedDB = undefined;
    await assert.rejects(browserInstallStore(g).deleteDatabase("sw-meta"));
  }
});
