// SPDX-License-Identifier: AGPL-3.0-only
// Dedicated module Worker: the only place the Rust core (keys, vault
// session, relay WebSocket) is loaded. Spawned by the shell; talks only to it.

import init, { Client, qrMatrix } from "./core/signal_web_core.js";
import { CORE_LOAD_FAILED_TEXT, type WorkerEvent } from "./protocol.js";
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

const handler = init().then(() => startWorker({
  pair: (r, o, name, onOffer, onSas, onState) => Client.pair(r, o, name, onOffer, onSas, onState),
  qrMatrix,
}, relayUrl, pageOrigin, (e, transfer) => scope.postMessage(e, transfer ?? [])));

// The fixed text only: the exception's own message (paths, engine details) never reaches the UI.
handler.catch(() => {
  scope.postMessage({ t: "error", where: "core", code: "failed", message: CORE_LOAD_FAILED_TEXT });
});

scope.onmessage = (e: MessageEvent) => {
  void handler.then((h) => h(e.data)).catch(() => {});
};
