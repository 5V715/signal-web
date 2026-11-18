// SPDX-License-Identifier: AGPL-3.0-only

// Minimal promise wrapper over IndexedDB for the core worker: one database
// `signal-web`, one object store `kv`, keys and values are Uint8Array (keys
// come back as ArrayBuffer from IndexedDB and are returned as Uint8Array).
// Every write resolves only once its transaction has committed.

const DB_NAME = 'signal-web';
const STORE = 'kv';

let dbPromise = null;

function openDb() {
  if (dbPromise === null) {
    dbPromise = new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 1);
      req.onupgradeneeded = () => {
        req.result.createObjectStore(STORE);
      };
      req.onsuccess = () => {
        const db = req.result;
        // Another tab upgrading the schema: let it, reopen on next use.
        db.onversionchange = () => {
          db.close();
          dbPromise = null;
        };
        resolve(db);
      };
      req.onerror = () => reject(req.error);
      req.onblocked = () => reject(new Error('indexeddb open blocked'));
    });
    dbPromise.catch(() => {
      dbPromise = null;
    });
  }
  return dbPromise;
}

// Run `fn(store)` (which returns an IDBRequest) in one transaction; resolves
// with `map(request, true)` after the transaction completes. With
// `constraintOk`, a ConstraintError (`add` on an existing key) resolves with
// `map(request, false)` instead of aborting.
async function run(mode, fn, map, constraintOk = false) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, mode);
    const req = fn(tx.objectStore(STORE));
    let out;
    req.onsuccess = () => {
      out = map(req, true);
    };
    req.onerror = (ev) => {
      // `add` on an existing key: report false instead of aborting.
      if (constraintOk && req.error && req.error.name === 'ConstraintError') {
        ev.preventDefault();
        ev.stopPropagation();
        out = map(req, false);
      }
    };
    tx.oncomplete = () => resolve(out);
    tx.onerror = () => reject(tx.error || new Error('indexeddb transaction failed'));
    tx.onabort = () => reject(tx.error || new Error('indexeddb transaction aborted'));
  });
}

const nothing = () => undefined;

export function idbGet(key) {
  return run('readonly', (s) => s.get(key), (r) =>
    r.result === undefined ? undefined : new Uint8Array(r.result));
}

export function idbPut(key, value) {
  return run('readwrite', (s) => s.put(value, key), nothing);
}

export function idbAdd(key, value) {
  return run('readwrite', (s) => s.add(value, key), (_r, ok) => ok, true);
}

export function idbDelete(key) {
  return run('readwrite', (s) => s.delete(key), nothing);
}

export function idbClear() {
  return run('readwrite', (s) => s.clear(), nothing);
}

// Smallest key greater than every key starting with `prefix` (null: none).
function successor(prefix) {
  const end = new Uint8Array(prefix);
  for (let i = end.length - 1; i >= 0; i--) {
    if (end[i] !== 0xff) {
      end[i] += 1;
      return end.slice(0, i + 1);
    }
  }
  return null;
}

// All [key, value] pairs whose key starts with `prefix`, in key order.
export async function idbScanPrefix(prefix) {
  const end = successor(prefix);
  const range = end === null
    ? IDBKeyRange.lowerBound(prefix)
    : IDBKeyRange.bound(prefix, end, false, true);
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, 'readonly');
    const out = [];
    const req = tx.objectStore(STORE).openCursor(range);
    req.onsuccess = () => {
      const c = req.result;
      if (c) {
        out.push([new Uint8Array(c.key), new Uint8Array(c.value)]);
        c.continue();
      }
    };
    tx.oncomplete = () => resolve(out);
    tx.onerror = () => reject(tx.error || new Error('indexeddb transaction failed'));
    tx.onabort = () => reject(tx.error || new Error('indexeddb transaction aborted'));
  });
}
