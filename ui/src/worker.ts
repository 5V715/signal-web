// SPDX-License-Identifier: AGPL-3.0-only
// Dedicated module Worker: the only place the Rust core (keys, vault
// session, relay WebSocket) is loaded. Spawned by the shell; talks only to it.

import init, { Client, qrMatrix } from "./core/signal_web_core.js";
import { LIMITS, type WorkerEvent } from "./protocol.js";
import { startWorker } from "./worker-logic.js";

interface WorkerScope {
  location: { origin: string };
  postMessage(m: WorkerEvent, transfer?: Transferable[]): void;
  onmessage: ((e: MessageEvent) => void) | null;
}

const scope = self as unknown as WorkerScope;
// The relay serves this bundle and the /tunnel endpoint on the same origin.
const relayUrl = scope.location.origin.replace(/^http/, "ws");
// The page origin the vault is bound to (`vaultctl init --app signal-web --origin ...`).
const pageOrigin = scope.location.origin;

const handler = init().then((out) => {
  const memory = (out as { memory?: WebAssembly.Memory } | undefined)?.memory;
  return startWorker({
    pair: (r, o, name, onOffer, onSas, onState) => Client.pair(r, o, name, onOffer, onSas, onState),
    qrMatrix,
    isWasmMemory: (b) => memory !== undefined && b === memory.buffer,
  }, relayUrl, pageOrigin, (e, transfer) => scope.postMessage(e, transfer ?? []));
});

handler.catch((e: unknown) => {
  const message = ("could not load the core: " + (e instanceof Error ? e.message : String(e))).slice(0, LIMITS.message);
  scope.postMessage({ t: "error", where: "core", code: "failed", message });
});

scope.onmessage = (e: MessageEvent) => {
  void handler.then((h) => h(e.data)).catch(() => {});
};
