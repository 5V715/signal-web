// SPDX-License-Identifier: AGPL-3.0-only
// Types for web/lock.mjs (shipped next to shell.js in the bundle).

export const LOCK_NAME: "signal-web-connection";

export function acquireConnectionLock(onLost?: (e?: unknown) => void, locks?: LockManager): Promise<boolean>;
