// SPDX-License-Identifier: AGPL-3.0-only
// Core worker logic, independent of the wasm module so it can be tested with
// a fake core. This compartment alone holds keys, the vault session and
// the network; it renders nothing and only emits WorkerEvents.
import { LIMITS, MAX_ATTACHMENT_BYTES, MAX_CONTENT_TYPE, isSas, parseConversation, parseCoreHistoryImported, parseCoreHistoryStatus, parseCoreLoadAnswer, parseCoreMediaBacklog, parseCoreMediaLoadStatus, parseMessage, parseShellCommand, parseWorkerEvent, } from "./protocol.js";
/** Device name shown on the phone for the pairing. */
const DEVICE_NAME = "signal-web (browser)";
export const PAGE_SIZE = 50;
/** Core close reason text -> the fixed set the UI has text for. */
export function closeReason(reason) {
    if (reason === undefined)
        return "failed";
    if (reason === "locked")
        return "locked";
    if (reason === "denied")
        return "denied";
    if (reason === "wrong app")
        return "wrongApp"; // vault-client CloseReason::WrongApp
    if (reason.startsWith("terminated"))
        return "terminated";
    return "failed";
}
function errMessage(e) {
    const m = e instanceof Error ? e.message : String(e);
    return m.slice(0, LIMITS.message);
}
const ATTACHMENT_CODES = [
    "gone", "network", "damaged", "tooLarge", "notFound", "capReached", "unavailable", "cancelled",
];
/**
 * Core rejection -> attachment error code. Anything else (core text, a panic) never
 * crosses; it is reported as "network", a code the user can retry.
 */
export function attachmentCode(e) {
    const m = e instanceof Error ? e.message : undefined;
    return m !== undefined && ATTACHMENT_CODES.includes(m) ? m : "network";
}
/**
 * The exact bytes of `u` in an ArrayBuffer of their own, safe to transfer.
 * Today the core hands over a JS-owned copy covering its whole buffer, which is
 * transferred as is. Anything else (a view into a larger buffer, a
 * SharedArrayBuffer, possibly wasm memory) is copied into a fresh ArrayBuffer, and
 * the source is never written to: telling wasm memory apart cannot be done
 * reliably, and transferring or zeroing a live slice of the core's heap would
 * corrupt it.
 */
export function ownBuffer(u) {
    const b = u.buffer;
    if (b instanceof ArrayBuffer && u.byteOffset === 0 && u.byteLength === b.byteLength)
        return b;
    const copy = new Uint8Array(u.byteLength);
    copy.set(u);
    return copy.buffer;
}
/** Core JSON message -> protocol Message (body capped to the protocol limit). */
export function toMessage(x) {
    if (typeof x === "object" && x !== null && typeof x.body === "string") {
        const body = x.body;
        if (body.length > LIMITS.body)
            x = { ...x, body: body.slice(0, LIMITS.body) };
    }
    return parseMessage(x);
}
function toConversation(x) {
    if (typeof x === "object" && x !== null && typeof x.title === "string") {
        const title = x.title;
        if (title.length > LIMITS.title)
            x = { ...x, title: title.slice(0, LIMITS.title) };
    }
    return parseConversation(x);
}
function parseJson(json) {
    try {
        return JSON.parse(json);
    }
    catch {
        return null;
    }
}
/** Row-major Uint8Array (1 = dark) -> boolean[][]. */
export function qrRows(size, modules) {
    if (!Number.isInteger(size) || size <= 0 || modules.length !== size * size)
        throw new Error("bad QR matrix");
    const rows = [];
    for (let r = 0; r < size; r++)
        rows.push(Array.from(modules.subarray(r * size, (r + 1) * size), (v) => v !== 0));
    return rows;
}
/**
 * Start the worker state machine. Returns the handler for raw incoming
 * messages (validated with parseShellCommand; invalid ones are dropped).
 */
export function startWorker(core, relayUrl, pageOrigin, postRaw) {
    // Validate our own output too: the shell would drop it anyway.
    const post = (e) => {
        // Conversation updates still pending go first: nothing overtakes them.
        flushConversations();
        const ok = parseWorkerEvent(e);
        if (!ok)
            return;
        // Attachment bytes are moved, never copied (postMessage transfer list).
        if (ok.t === "attachment")
            postRaw(ok, [ok.bytes]);
        else
            postRaw(ok);
    };
    const fail = (where, e) => {
        const message = errMessage(e);
        post({ t: "error", where, code: "failed", message });
    };
    let client = null;
    /** The client between `pair()` and "active": the one a code decision goes to. */
    let pairing = null;
    let starting = false;
    let lockRequested = false; // lock arrived while pairing was starting: honour it once the handle exists
    let generation = 0; // bumps on lock/unlink: late results of an old client are dropped
    // Generation whose client is linking (null: none). A link abandoned by
    // lock/unlink belongs to an old generation and never blocks a new one.
    let linkingGen = null;
    /** The conversation the shell last opened, in generation `gen` (its messages reload after an import batch). */
    let openConv = null;
    /** The theme choice of the open session, as last reported (dark when none). */
    let themeSetting = "dark";
    /** Bumped by every setTheme: a read that started before one is stale. */
    let themeWrites = 0;
    let rejectPair = null;
    let abortReason = "locked"; // reported when a start-up abort (lock / bad SAS) wins
    /** Back to the pair screen: the UI drops everything it showed, then explains why. */
    const postClosed = (reason) => {
        post({ t: "state", state: "pair" });
        post({ t: "pairState", state: "closed", reason });
    };
    /** End the vault session of `c` from our side (lock, unlinked) and report it. */
    async function dropClient(c, reason) {
        if (client === c)
            client = null;
        themeSetting = "dark";
        if (pairing === c)
            pairing = null;
        generation++;
        linkingGen = null;
        // Clear the screen first: the lock can take seconds (goodbye, loop teardown).
        postClosed(reason);
        rejectPair?.(new Error(reason)); // settle a pending pair handler
        rejectPair = null;
        await c.lock().catch(() => { }); // dropping the handle below stops the loop anyway
        c.free?.();
    }
    /** Protocol error while pairing: close the session (the handle may not exist yet). */
    const closeBy = (c, gen, reason) => {
        if (gen !== generation)
            return;
        if (c && client === c)
            void dropClient(c, reason);
        else {
            lockRequested = true;
            abortReason = reason;
        }
    };
    const postMessages = (convId, raw, append) => {
        if (!Array.isArray(raw))
            return;
        const items = [];
        for (const x of raw) {
            const m = toMessage(x);
            if (m && m.convId === convId)
                items.push(m);
        }
        for (let i = 0; i < items.length; i += LIMITS.messages) {
            post({ t: "messages", convId, items: items.slice(i, i + LIMITS.messages), append });
        }
    };
    /**
     * conversationUpdated events not posted yet: the latest state per conversation id,
     * of generation `pendingGen`. Posted together as one "conversations" message (so
     * the renderer rebuilds its list once, e.g. once per import batch, whose updates
     * the core emits back to back) before anything else is posted and at the latest in
     * a microtask: nothing is lost or reordered against the other posts.
     */
    let pendingConvs = new Map();
    let pendingGen = 0;
    let flushQueued = false;
    const flushConversations = () => {
        if (pendingConvs.size === 0)
            return;
        const items = [...pendingConvs.values()];
        const gen = pendingGen;
        pendingConvs = new Map();
        if (gen !== generation)
            return; // a locked session's updates are dropped
        for (let i = 0; i < items.length; i += LIMITS.conversations) {
            post({ t: "conversations", items: items.slice(i, i + LIMITS.conversations) });
        }
    };
    const queueConversation = (gen, c) => {
        if (pendingGen !== gen)
            pendingConvs = new Map();
        pendingGen = gen;
        pendingConvs.set(c.id, c);
        if (flushQueued)
            return;
        flushQueued = true;
        queueMicrotask(() => {
            flushQueued = false;
            flushConversations();
        });
    };
    const onCoreEvent = (gen) => (json) => {
        if (gen !== generation)
            return;
        const e = parseJson(json);
        if (!e || typeof e !== "object")
            return;
        if (e.type === "conversationUpdated") {
            const c = toConversation(e.conversation);
            if (c)
                queueConversation(gen, c);
            return;
        }
        // Any other event (historyImported ends an import batch) posts the pending updates.
        flushConversations();
        switch (e.type) {
            case "messageAdded":
            case "messageUpdated": {
                const m = toMessage(e.message);
                if (m)
                    post({ t: "messages", convId: m.convId, items: [m], append: true });
                return;
            }
            case "identityChanged":
                if (typeof e.convId === "string")
                    post({ t: "identityChanged", convId: e.convId });
                return;
            case "keepCapReached":
                post({ t: "keepCapReached" });
                return;
            case "historyProgress":
                // Fixed fields only; the parser drops anything else.
                post((!Object.hasOwn(e, "older")
                    ? { t: "historyProgress", phase: e.phase, done: e.done, total: e.total, detail: e.detail }
                    : { t: "historyProgress", phase: e.phase, done: e.done, total: e.total, detail: e.detail, older: e.older }));
                return;
            case "messageRemoved":
                post({ t: "messageRemoved", convId: e.convId, messageId: e.messageId });
                return;
            // Fixed fields only (the parser drops anything else); messagesDone is not shown.
            case "mediaBackfillProgress":
                post({ t: "mediaBackfill", done: e.conversationsDone, total: e.conversationsTotal });
                return;
            case "mediaLoadProgress":
                post({ t: "mediaLoadProgress", done: e.done, total: e.total, bytesDone: e.bytesDone,
                    bytesTotal: e.bytesTotal, failed: e.failed });
                return;
            case "mediaLoadDone":
                post({ t: "mediaLoadDone", kept: e.kept, failed: e.failed });
                return;
            case "historyImported": {
                // An import batch changed these conversations (each also came as
                // conversationUpdated): reload the open one's latest page.
                const ids = parseCoreHistoryImported(e);
                const open = openConv;
                const c = client;
                if (!ids || !c || !open || open.gen !== gen || !ids.includes(open.id))
                    return;
                void reloadOpen(c, gen, open.id);
                return;
            }
            case "unlinked": {
                // The core wiped the local store.
                const c = client;
                post({ t: "unlinked" });
                if (c)
                    void dropClient(c, "locked"); // closes the vault session
                return;
            }
            default:
                return; // decryptionError and future events: nothing to show in M1
        }
    };
    /**
     * The latest page of the open conversation `convId` again, merged into the view as
     * older history (no scroll jump, not taken as new messages to mark read).
     */
    async function reloadOpen(c, gen, convId) {
        try {
            const raw = parseJson(await c.messages(convId, Number.NaN, PAGE_SIZE));
            if (gen === generation && openConv?.id === convId)
                postMessages(convId, raw, false);
        }
        catch (e) {
            if (gen === generation)
                fail("core", e);
        }
    }
    /**
     * No history transfer runs although the last phase says one was past the wait
     * (downloading, checking or importing): it ended unfinished, its state kept for
     * the next unlock. An unreadable status counts as not halted.
     */
    async function historyHalted(c) {
        try {
            const s = parseCoreHistoryStatus(parseJson(await c.historyStatus()));
            return s !== null && !s.running &&
                (s.phase === "downloading" || s.phase === "verifying" || s.phase === "importing");
        }
        catch {
            return false;
        }
    }
    /**
     * The media load job of this session, if any, as progress (shown with Stop); a job
     * whose progress cannot be read is "unreadable" (still shown with Stop, which deletes
     * it). Returns whether a job exists.
     */
    async function postMediaLoadStatus(c, gen) {
        let p;
        try {
            p = parseCoreMediaLoadStatus(parseJson(await c.mediaLoadStatus()));
        }
        catch {
            p = null;
        }
        if (gen !== generation)
            return false;
        if (p === "none")
            return false;
        if (p === null)
            post({ t: "mediaLoadState", state: "unreadable" });
        else
            post(p);
        return true;
    }
    async function loadConversations(c, gen) {
        const raw = parseJson(await c.conversations());
        if (gen !== generation || !Array.isArray(raw))
            return;
        const items = raw.map(toConversation).filter((x) => x !== null);
        for (let i = 0; i < items.length; i += LIMITS.conversations) {
            post({ t: "conversations", items: items.slice(i, i + LIMITS.conversations) });
        }
    }
    /**
     * Read the session's theme choice (missing, unreadable or anything but "light": dark,
     * e.g. an earlier build's "system") into `themeSetting`,
     * unless a setTheme started meanwhile (its result wins). Before the screen is posted,
     * so that the screen and its theme arrive back to back.
     */
    async function loadTheme(c) {
        const writes = themeWrites;
        let setting = "dark";
        try {
            if (await c.getTheme() === "light")
                setting = "light";
        }
        catch {
            // An unreadable record: dark.
        }
        if (writes === themeWrites)
            themeSetting = setting;
    }
    /** An unlocked screen and the setting in force, back to back. */
    const postUnlocked = (state) => {
        post({ t: "state", state });
        post({ t: "themeSetting", setting: themeSetting });
    };
    async function goOnline(c, gen) {
        await loadTheme(c);
        if (gen !== generation)
            return;
        postUnlocked("chats");
        post({ t: "connection", state: "connecting" });
        try {
            await c.connect(onCoreEvent(gen));
            if (gen === generation)
                post({ t: "connection", state: "online" });
        }
        catch (e) {
            if (gen !== generation)
                return;
            post({ t: "connection", state: "offline" });
            fail("core", e);
        }
        try {
            await loadConversations(c, gen);
        }
        catch (e) {
            if (gen === generation)
                fail("core", e);
        }
        // A media load still running from an earlier session resumes: show it.
        if (gen === generation)
            await postMediaLoadStatus(c, gen);
    }
    async function openAttachment(c, gen, msgId, index, purpose) {
        let code;
        try {
            const r = await c.openAttachment(msgId, index);
            if (gen !== generation)
                return;
            if (!r || !(r.bytes instanceof Uint8Array) || typeof r.contentType !== "string") {
                code = "damaged";
            }
            else if (r.bytes.byteLength > MAX_ATTACHMENT_BYTES) {
                code = "tooLarge";
            }
            else {
                const contentType = r.contentType.length <= MAX_CONTENT_TYPE ? r.contentType : "application/octet-stream";
                post({ t: "attachment", msgId, index, contentType, bytes: ownBuffer(r.bytes), purpose });
                return;
            }
        }
        catch (e) {
            if (gen !== generation)
                return;
            code = attachmentCode(e);
        }
        post({ t: "attachmentError", msgId, index, code });
    }
    async function handle(cmd) {
        switch (cmd.t) {
            case "pair": {
                if (client || starting)
                    return;
                starting = true;
                lockRequested = false;
                abortReason = "locked";
                const gen = ++generation;
                let ready;
                const active = new Promise((res, rej) => { ready = { res, rej }; });
                rejectPair = ready.rej;
                active.catch(() => { }); // settled before anyone awaits it (lock during start): not unhandled
                let c;
                try {
                    c = await core.pair(relayUrl, pageOrigin, DEVICE_NAME, (text) => {
                        core.qrMatrix(text).then((q) => { if (gen === generation)
                            post({ t: "pairOffer", size: q.size, modules: qrRows(q.size, q.modules) }); }, () => { if (gen === generation)
                            closeBy(c, gen, "failed"); });
                    }, (sas) => {
                        if (gen !== generation)
                            return;
                        if (typeof sas === "string" && isSas(sas))
                            post({ t: "pairSas", sas });
                        else
                            closeBy(c, gen, "failed"); // malformed code: protocol error
                    }, (state, reason) => {
                        if (gen !== generation)
                            return;
                        if (state === "pairing" || state === "awaitingApproval")
                            post({ t: "pairState", state });
                        else if (state === "active")
                            ready.res();
                        else if (state === "closed") {
                            ready.rej(new Error(reason ?? "closed"));
                            if (client === c && c) {
                                // The vault session ended: cache and keys are gone.
                                client = null;
                                themeSetting = "dark";
                                generation++;
                                linkingGen = null;
                                c.free?.();
                                postClosed(closeReason(reason));
                            }
                        }
                    });
                }
                catch {
                    if (gen === generation)
                        postClosed("failed");
                    return;
                }
                finally {
                    starting = false;
                }
                if (gen !== generation)
                    return;
                if (lockRequested) {
                    lockRequested = false;
                    generation++;
                    await c.lock().catch(() => { });
                    c.free?.();
                    postClosed(abortReason);
                    return;
                }
                client = c;
                pairing = c;
                try {
                    await active;
                }
                catch (e) {
                    if (gen === generation) {
                        // Denied, cancelled or failed before the vault approved.
                        client = null;
                        themeSetting = "dark";
                        generation++;
                        c.free?.();
                        postClosed(closeReason(e instanceof Error ? e.message : undefined));
                    }
                    return;
                }
                finally {
                    if (pairing === c)
                        pairing = null;
                }
                if (gen !== generation)
                    return;
                if (await c.isLinked())
                    await goOnline(c, gen);
                else if (gen === generation) {
                    await loadTheme(c);
                    if (gen === generation)
                        postUnlocked("link");
                }
                return;
            }
            case "confirmSas":
            case "cancelPairing": {
                // Only for the session still comparing codes (not yet active).
                const c = pairing;
                if (!c)
                    return;
                try {
                    await (cmd.t === "confirmSas" ? c.confirmSas() : c.cancelPairing());
                }
                catch {
                    // Refused (no code yet, already cancelled, already active or closed): the
                    // session reports its state; nothing to do here.
                }
                return;
            }
            case "startLinking": {
                const c = client;
                if (!c || linkingGen === generation)
                    return;
                const gen = generation;
                linkingGen = gen;
                post({ t: "linkStatus", status: "waiting" });
                try {
                    await c.startLinking(cmd.deviceName, cmd.withHistory, cmd.historyDays, (url) => {
                        core.qrMatrix(url).then((q) => { if (gen === generation)
                            post({ t: "qr", size: q.size, modules: qrRows(q.size, q.modules) }); }, (e) => { if (gen === generation)
                            fail("link", e); });
                    });
                }
                catch (e) {
                    if (gen === generation) {
                        post({ t: "linkStatus", status: "error" });
                        fail("link", e);
                    }
                    return;
                }
                finally {
                    if (linkingGen === gen)
                        linkingGen = null;
                }
                if (gen === generation)
                    await goOnline(c, gen);
                return;
            }
            case "openConversation":
            case "loadMore": {
                const c = client;
                if (!c)
                    return;
                const gen = generation;
                if (cmd.t === "openConversation")
                    openConv = { id: cmd.convId, gen };
                const before = cmd.t === "loadMore" ? cmd.before : Number.NaN;
                try {
                    const raw = parseJson(await c.messages(cmd.convId, before, PAGE_SIZE));
                    if (gen === generation)
                        postMessages(cmd.convId, raw, cmd.t === "openConversation");
                }
                catch (e) {
                    if (gen === generation)
                        fail("core", e);
                }
                return;
            }
            case "sendText": {
                const c = client;
                if (!c)
                    return;
                const gen = generation;
                try {
                    const out = parseJson(await c.sendText(cmd.convId, cmd.text));
                    if (gen !== generation || !out)
                        return;
                    const m = toMessage(out.message);
                    if (m)
                        post({ t: "messages", convId: m.convId, items: [m], append: true });
                    if (typeof out.persistError === "string" && out.persistError) {
                        fail("send", "sent, but could not be saved locally: " + out.persistError);
                    }
                }
                catch (e) {
                    if (gen === generation)
                        fail("send", e);
                }
                return;
            }
            case "openAttachment": {
                const c = client;
                // No session: answer anyway, so the shell's in-flight slot is released.
                if (!c)
                    post({ t: "attachmentError", msgId: cmd.msgId, index: cmd.index, code: "network" });
                else
                    await openAttachment(c, generation, cmd.msgId, cmd.index, cmd.purpose);
                return;
            }
            case "keepAttachment":
            case "unkeepAttachment": {
                const c = client;
                if (!c) {
                    post({ t: "attachmentError", msgId: cmd.msgId, index: cmd.index, code: "network" });
                    return;
                }
                const gen = generation;
                try {
                    await (cmd.t === "keepAttachment" ? c.keepAttachment(cmd.msgId, cmd.index) : c.unkeepAttachment(cmd.msgId, cmd.index));
                }
                catch (e) {
                    if (gen === generation)
                        post({ t: "attachmentError", msgId: cmd.msgId, index: cmd.index, code: attachmentCode(e) });
                }
                return;
            }
            case "setAutoKeep": {
                const c = client;
                if (!c)
                    return;
                const gen = generation;
                try {
                    await c.setAutoKeep(cmd.convId, cmd.on);
                }
                catch (e) {
                    if (gen === generation)
                        fail("core", e);
                }
                return;
            }
            case "setTheme": {
                const c = client;
                if (!c)
                    return;
                const gen = generation;
                themeWrites++;
                try {
                    await c.setTheme(cmd.mode);
                    if (gen !== generation)
                        return;
                    themeSetting = cmd.mode;
                }
                catch (e) {
                    if (gen !== generation)
                        return;
                    fail("core", e);
                }
                post({ t: "themeSetting", setting: themeSetting });
                return;
            }
            case "skipHistory":
            case "stopHistory": {
                const c = client;
                const action = cmd.t === "skipHistory" ? "skip" : "stop";
                if (!c) {
                    post({ t: "historyAction", action, ok: false });
                    return;
                }
                const gen = generation;
                let ok = true;
                try {
                    // A skip can race a lock and fail: the UI shows that, it never assumes success.
                    await (cmd.t === "skipHistory" ? c.skipHistory() : c.stopHistory());
                }
                catch {
                    ok = false;
                }
                // A skip refused after it ended the wait (the download had just begun) also
                // ended this session's transfer: its last phase is stale. Ask the core.
                const halted = !ok && cmd.t === "skipHistory" && await historyHalted(c);
                if (gen !== generation)
                    return;
                post({ t: "historyAction", action, ok });
                if (halted)
                    post({ t: "historyHalted" });
                return;
            }
            case "markRead": {
                const c = client;
                if (!c)
                    return;
                // Best effort: the next open or message tries again.
                await c.markConversationRead(cmd.convId).catch(() => { });
                return;
            }
            case "cancelAttachment": {
                const c = client;
                if (!c)
                    return;
                try {
                    c.cancelAttachment(cmd.msgId, cmd.index);
                }
                catch {
                    // Nothing ran: nothing to cancel.
                }
                return;
            }
            case "mediaBacklog": {
                const c = client;
                if (!c) {
                    post({ t: "mediaBacklog", status: "failed" });
                    return;
                }
                const gen = generation;
                let table;
                try {
                    table = parseCoreMediaBacklog(parseJson(await c.mediaBacklog()));
                }
                catch {
                    table = null;
                }
                if (gen !== generation)
                    return;
                post(table ?? { t: "mediaBacklog", status: "failed" });
                return;
            }
            case "loadMedia": {
                const c = client;
                if (!c) {
                    post({ t: "mediaLoadState", state: "failed" });
                    return;
                }
                const gen = generation;
                let answer;
                try {
                    answer = parseCoreLoadAnswer(parseJson(await c.loadMedia(cmd.days, cmd.maxBytes)));
                }
                catch {
                    answer = null;
                }
                if (gen !== generation)
                    return;
                // A job exists: its progress (or "unreadable") first, so the UI shows it with Stop.
                if (answer === "alreadyRunning")
                    await postMediaLoadStatus(c, gen);
                if (gen !== generation)
                    return;
                post({ t: "mediaLoadState", state: answer ?? "failed" });
                return;
            }
            case "stopMediaLoad": {
                const c = client;
                if (!c) {
                    post({ t: "mediaLoadState", state: "stopFailed" });
                    return;
                }
                const gen = generation;
                let ok = true;
                try {
                    await c.stopMediaLoad();
                }
                catch {
                    ok = false;
                }
                if (gen === generation)
                    post({ t: "mediaLoadState", state: ok ? "stopped" : "stopFailed" });
                return;
            }
            case "resetData": {
                const c = client;
                if (!c)
                    return;
                let ok = true;
                try {
                    await c.resetData(cmd.confirm);
                }
                catch {
                    ok = false;
                }
                // The core locked the session (its vault session may already have
                // reported "closed"): the outcome, then back to the pair screen.
                post({ t: "reset", ok });
                if (client === c)
                    await dropClient(c, "locked");
                return;
            }
            case "lock": {
                if (starting)
                    lockRequested = true;
                const c = client;
                if (!c)
                    return;
                await dropClient(c, "locked");
                return;
            }
        }
    }
    // Nothing is stored in the browser: start at the pair screen and pair at once.
    post({ t: "state", state: "pair" });
    void handle({ t: "pair" });
    return async (data) => {
        const cmd = parseShellCommand(data);
        if (cmd)
            await handle(cmd);
    };
}
