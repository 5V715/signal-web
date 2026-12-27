// SPDX-License-Identifier: AGPL-3.0-only
// Dedicated module Worker: the only place the Rust core (keys, vault
// session, relay WebSocket) is loaded. Spawned by the shell; talks only to it.
import init, { Client, qrMatrix } from "./core/signal_web_core.js";
import { CORE_LOAD_FAILED_TEXT } from "./protocol.js";
import { isTrap, startWorker } from "./worker-logic.js";
const scope = self;
// The relay serves this bundle and the /tunnel endpoint on the same origin.
const relayUrl = scope.location.origin.replace(/^http/, "ws");
// The page origin the vault is bound to (`vaultctl init --app signal-web --origin ...`).
const pageOrigin = scope.location.origin;
/**
 * A wasm trap poisons the instance: rethrown as an uncaught error (once), so the worker's
 * error event reaches the shell, which shows "coreFailed" and terminates the worker on the
 * next lock. Ordinary core rejections stay with the worker's own error handling.
 */
const reportedTraps = new WeakSet();
function reportTrap(e) {
    if (!isTrap(e) || reportedTraps.has(e))
        return;
    reportedTraps.add(e);
    setTimeout(() => { throw e; }, 0);
}
const handler = init().then(() => startWorker({
    pair: (r, o, name, onOffer, onSas, onState) => Client.pair(r, o, name, onOffer, onSas, onState),
    qrMatrix,
}, relayUrl, pageOrigin, (e, transfer) => scope.postMessage(e, transfer ?? []), reportTrap));
// The fixed text only: the exception's own message (paths, engine details) never reaches the UI.
handler.catch(() => {
    scope.postMessage({ t: "error", where: "core", code: "failed", message: CORE_LOAD_FAILED_TEXT });
});
scope.onmessage = (e) => {
    // An uncaught trap of a command is reported too (an ordinary rejection is dropped as before).
    void handler.then((h) => h(e.data)).catch(reportTrap);
};
