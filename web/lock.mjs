// SPDX-License-Identifier: AGPL-3.0-only
// One connection per browser profile: hold a Web Lock until the page unloads.

export const LOCK_NAME = "signal-web-connection";

/**
 * Resolves true if this page now owns the connection lock, false if another
 * tab holds it (or Web Locks are unsupported). The lock is held until unload.
 * `onLost` runs if the lock request settles after having been granted.
 */
export function acquireConnectionLock(onLost, locks = globalThis.navigator?.locks) {
  if (!locks || typeof locks.request !== "function") return Promise.resolve(false);
  return new Promise((resolve, reject) => {
    let granted = false;
    const held = locks.request(LOCK_NAME, { ifAvailable: true }, (lock) => {
      if (!lock) {
        resolve(false);
        return undefined;
      }
      granted = true;
      resolve(true);
      return new Promise(() => {}); // never settles: released on page unload
    });
    Promise.resolve(held).then(
      () => { if (granted) onLost?.(); },
      (e) => { if (granted) onLost?.(e); else reject(e); },
    );
  });
}
