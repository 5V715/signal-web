// SPDX-License-Identifier: AGPL-3.0-only
// Removes this install for "Load new build": every service worker registration
// of this origin, the release caches and the service worker's IndexedDB. Nothing
// else is touched (the vault and other caches or databases stay). Trusted shell
// code only; the renderer never reaches it.
//
// The three names are copied from web/release.mjs (RELEASE_CACHE_PREFIX,
// the `sw-meta` database of idbMeta, INSTALL_LOCK); a test pins them to it.
// They are copied, not imported, so the service worker's sources stay unchanged.

export const RELEASE_CACHE_PREFIX = "release-";
export const SW_META_DB = "sw-meta";
export const INSTALL_LOCK = "signal-web-sw-install";

export interface InstallStore {
  /** Every service worker registration of this origin. */
  registrations(): Promise<readonly { unregister(): Promise<boolean> }[]>;
  cacheKeys(): Promise<readonly string[]>;
  /** Resolves false when no cache of that name exists (already gone, which is the goal); rejects on error. */
  deleteCache(name: string): Promise<boolean>;
  /** Resolves on success, rejects on error; "blocked" only waits (the SW's connections are short-lived). */
  deleteDatabase(name: string): Promise<void>;
  /** Runs fn holding INSTALL_LOCK (Web Locks), or directly where Web Locks are absent. */
  withInstallLock<T>(fn: () => Promise<T>): Promise<T>;
}

/**
 * Unregister every registration first, without the lock: unregister() waits for a running
 * install job, whose install event asks for INSTALL_LOCK, so holding the lock across it would
 * stall both until the browser gives up. Once unregistered, no new install job can run.
 * Then delete the release caches and the meta database under INSTALL_LOCK, so an install or
 * update check still running in the old worker cannot recreate a cache or a pin halfway (its
 * locked writes). A read outside the lock (idbMeta's open) may recreate an empty `sw-meta`,
 * which is the same as none: the installer starts fresh.
 * `proceed` (default: always) is checked once the registrations are known and before each
 * unregister: false stops there with false, touching nothing more. An unregister already in
 * flight cannot be cancelled.
 * An unregister failure stops before anything is deleted and before the lock is taken (the
 * install stays intact). A later failure is recorded and the remaining deletions still run.
 * true only if every step succeeded. Never rejects.
 */
export async function clearInstall(store: InstallStore, proceed: () => boolean = () => true): Promise<boolean> {
  try {
    const regs = await store.registrations();
    if (!proceed()) return false;
    for (const reg of regs) {
      if (!proceed()) return false;
      if ((await reg.unregister()) !== true) return false;
    }
    return await store.withInstallLock(async () => {
      let ok = true;
      for (const key of await store.cacheKeys()) {
        if (!key.startsWith(RELEASE_CACHE_PREFIX)) continue;
        try {
          // false = already gone, which is the goal; only a rejection is a failure.
          await store.deleteCache(key);
        } catch {
          ok = false;
        }
      }
      try {
        await store.deleteDatabase(SW_META_DB);
      } catch {
        ok = false;
      }
      return ok;
    });
  } catch {
    return false;
  }
}

const missing = (api: string): Promise<never> => Promise.reject(new Error(`${api} unavailable`));

/** The page's InstallStore. A missing API makes its methods reject. */
export function browserInstallStore(g: {
  serviceWorker: ServiceWorkerContainer | undefined;
  caches: CacheStorage | undefined;
  indexedDB: IDBFactory | undefined;
  locks: LockManager | undefined;
}): InstallStore {
  return {
    registrations: () => (g.serviceWorker ? g.serviceWorker.getRegistrations() : missing("serviceWorker")),
    cacheKeys: () => (g.caches ? g.caches.keys() : missing("caches")),
    deleteCache: (name) => (g.caches ? g.caches.delete(name) : missing("caches")),
    deleteDatabase: (name) => {
      const idb = g.indexedDB;
      if (!idb) return missing("indexedDB");
      return new Promise<void>((resolve, reject) => {
        const req = idb.deleteDatabase(name);
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error ?? new Error("deleteDatabase failed"));
        // onblocked: keep waiting; success follows once the SW's connection closes.
      });
    },
    withInstallLock: async <T>(fn: () => Promise<T>): Promise<T> => {
      // request() resolves with fn's own result once fn settles; the lock is held until then.
      if (g.locks) return await g.locks.request(INSTALL_LOCK, () => fn());
      return await fn();
    },
  };
}
