// SPDX-License-Identifier: AGPL-3.0-only
// Dedicated module Worker: the only place the Rust core (keys, encrypted
// store, relay WebSocket) is loaded. Spawned by the shell; talks only to it.

import init, { Client, qrMatrix } from "./core/signal_web_core.js";
import { LIMITS, type WorkerEvent } from "./protocol.js";
import { startWorker } from "./worker-logic.js";

interface WorkerScope {
  location: { origin: string };
  postMessage(m: WorkerEvent): void;
  onmessage: ((e: MessageEvent) => void) | null;
}

const scope = self as unknown as WorkerScope;
// The relay serves this bundle and the /tunnel endpoint on the same origin.
const relayUrl = scope.location.origin.replace(/^http/, "ws");

const handler = init().then(() => startWorker({
  isInitialized: () => Client.isInitialized(),
  create: (r, p) => Client.create(r, p),
  unlock: (r, p) => Client.unlock(r, p),
  qrMatrix,
}, relayUrl, (e) => scope.postMessage(e)));

handler.catch((e: unknown) => {
  const message = ("could not load the core: " + (e instanceof Error ? e.message : String(e))).slice(0, LIMITS.message);
  scope.postMessage({ t: "error", where: "core", code: "failed", message });
});

scope.onmessage = (e: MessageEvent) => {
  void handler.then((h) => h(e.data)).catch(() => {});
};
