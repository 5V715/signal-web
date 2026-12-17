// SPDX-License-Identifier: AGPL-3.0-only
// Shell logic (top page). Boots the core worker and the sandboxed renderer,
// routes the typed message set between them and enforces: one connected tab
// (Web Lock), app-code integrity (service worker watcher), confirmation of
// links. It never renders message content; the only untrusted string it
// shows is a link's URL in the confirmation dialog, as text, in punycode.
// Environment access is injected (ShellEnv) so this is testable; shell.ts
// provides the browser implementation.
import { HISTORY_DAYS_DEFAULT, RESET_CONFIRM, parseRendererAction, parseWorkerEvent, } from "./protocol.js";
import { formatSize } from "./bytes.js";
/** How long to wait for the worker to confirm a lock before terminating it. */
export const LOCK_GRACE_MS = 2000;
/** The link dialog's "Open" button is disabled this long (no click-through). */
export const LINK_OPEN_DELAY_MS = 500;
/** sendText token bucket: a compromised renderer cannot flood the network. */
export const SEND_RATE_PER_S = 5;
export const SEND_BURST = 5;
/** http(s) URL in serialized (punycode host) form, or null. */
export function confirmableUrl(raw) {
    let u;
    try {
        u = new URL(raw);
    }
    catch {
        return null;
    }
    return u.protocol === "https:" || u.protocol === "http:" ? u : null;
}
/** Attachment opens (views plus saves) the shell lets be in flight at once. */
export const MAX_ATTACHMENTS_IN_FLIGHT = 4;
/** How long a save's blob URL lives after the click (Firefox and Safari need a moment). */
export const SAVE_REVOKE_MS = 1000;
/** Longest saved file name (code points). */
export const MAX_FILE_NAME = 120;
// Path separators, characters Windows refuses, control (C0, DEL, C1) and format
// characters (bidi overrides and isolates, ALM, LRM/RLM, zero-width), line and
// paragraph separators.
/** Zero shell-owned attachment bytes that are no longer needed. */
function wipe(b) {
    new Uint8Array(b).fill(0);
}
const UNSAFE_NAME = /[/\\:*?"<>|\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;
/**
 * The file name to save an attachment under: `raw` (sender-chosen, untrusted) without
 * path separators, control and bidi/format characters (no "invoice\u202Egpj.exe" that
 * reads as a .jpg), trimmed and at most MAX_FILE_NAME code points, keeping a short
 * alphanumeric extension. Empty: "attachment".
 */
export function saveFileName(raw) {
    // Leading and trailing dots and whitespace go too (no hidden ".bashrc", no "x.exe.").
    const ends = (v) => v.replace(/^[\s.]+|[\s.]+$/gu, "");
    const name = ends((raw ?? "").replace(UNSAFE_NAME, ""));
    const chars = Array.from(name);
    if (chars.length <= MAX_FILE_NAME)
        return name || "attachment";
    const ext = /\.[A-Za-z0-9]{1,10}$/.exec(name)?.[0] ?? "";
    return ends(chars.slice(0, MAX_FILE_NAME - ext.length).join("") + ext) || "attachment";
}
export async function startShell(env) {
    const { doc } = env;
    let screen = null;
    let stopped = false; // otherTab / integrityAlert: final
    let worker = null;
    let renderer = null;
    let release = 0;
    let channel = "release";
    let refused = null; // an update was refused (and why)
    let signer = ""; // fingerprint of the installed build's signer
    let pairClosed = false; // the vault session ended: a retry is allowed
    // A code is on the pair screen and the session is still open: the "Codes
    // match" / "Cancel" decision may be forwarded (the compare screen).
    let comparing = false;
    let shownContent = false; // the current renderer has shown chats/messages
    let pendingNotice = null; // explain the next pair screen
    // The history phase the worker last reported: a skip is only forwarded while it waits.
    let historyPhase = null;
    let dialog = null;
    // Conversation ids the worker announced, and the one the renderer opened.
    // Renderer actions naming any other id are dropped, so a compromised
    // renderer cannot send to (or read) an arbitrary service id.
    const known = new Set();
    const groups = new Set(); // M1 cannot send to these
    let openConv = null;
    // Messages of the open conversation the renderer was given: id -> file name per
    // attachment index. Attachment actions may only name these.
    const shownMsgs = new Map();
    // Saves asked for and not yet answered: key(msgId, index) -> file name. A save
    // started in one conversation may still finish after another was opened
    // (deliberate: the user asked for it); a lock or unlink forgets it.
    const pendingSaves = new Map();
    // Displays asked for and not yet answered: key(msgId, index).
    const pendingViews = new Set();
    const inFlight = () => pendingSaves.size + pendingViews.size;
    // Media picker requests forwarded and not answered yet: at most one of each kind in
    // flight (a renderer cannot queue up work in the core).
    let backlogPending = false;
    let loadPending = false;
    let stopPending = false;
    // Bytes waiting in the save dialog for the user's click (dropped with the dialog).
    let saveOffer = null;
    const attKey = (msgId, index) => JSON.stringify([msgId, index]);
    const objectUrls = env.objectUrls ?? {
        create: (b) => URL.createObjectURL(b),
        revoke: (u) => URL.revokeObjectURL(u),
    };
    const forgetSession = () => {
        historyPhase = null;
        known.clear();
        groups.clear();
        openConv = null;
        shownMsgs.clear();
        pendingSaves.clear();
        pendingViews.clear();
        backlogPending = false;
        loadPending = false;
        stopPending = false;
    };
    const now = env.now ?? (() => Date.now());
    let tokens = SEND_BURST;
    let refilledAt = now();
    const takeSendToken = () => {
        const t = now();
        tokens = Math.min(SEND_BURST, tokens + ((t - refilledAt) / 1000) * SEND_RATE_PER_S);
        refilledAt = t;
        if (tokens < 1)
            return false;
        tokens -= 1;
        return true;
    };
    const handle = { get screen() { return screen; } };
    // ---- theme ---------------------------------------------------------------------
    // The shell is the one source of truth: the theme in effect is the vault's choice,
    // reported by the worker while a session is unlocked, and dark otherwise. No system
    // preference is read. It themes its own document and tells the renderer.
    let theme = "dark";
    let sentTheme = null; // the last mode sent to the current renderer
    /** Apply the theme; `force`: send it to the renderer even if unchanged (a new one). */
    function applyTheme(force = false) {
        // `color-scheme` follows from the attribute in palette.css (no inline style).
        doc.documentElement.setAttribute("data-theme", theme);
        if (!renderer || (!force && theme === sentTheme))
            return;
        sentTheme = theme;
        renderer.post({ t: "theme", mode: theme });
    }
    /** Locked (or never unlocked): dark. */
    function themeToDefault() {
        theme = "dark";
        applyTheme();
    }
    applyTheme();
    // ---- shell-owned screens (trusted, static text) --------------------------
    function ownScreen(s) {
        screen = s;
        const [title, text] = s === "otherTab"
            ? ["signal-web is open in another tab",
                "Only one tab can be connected at a time. Close this tab and use the other one."]
            : ["App code could not be verified",
                "The app was not served by the verifying service worker, or a service worker update did not match the signed release. Do not pair with your vault. Close all signal-web tabs and report this."];
        const card = doc.createElement("section");
        card.className = "shell-card " + (s === "otherTab" ? "warn" : "danger");
        card.setAttribute("role", "alert");
        const h = doc.createElement("h1");
        h.textContent = title;
        const p = doc.createElement("p");
        p.textContent = text;
        card.append(h, p);
        closeDialog();
        doc.body.replaceChildren(card);
    }
    function stop(s) {
        if (stopped) {
            if (s === "integrityAlert")
                ownScreen(s); // an alert always wins
            return;
        }
        stopped = true;
        renderer?.destroy();
        renderer = null;
        themeToDefault();
        const w = worker;
        if (w) {
            w.post({ t: "lock" });
            const t = setTimeout(() => w.terminate(), LOCK_GRACE_MS);
            terminateOnLocked = () => { clearTimeout(t); w.terminate(); };
        }
        ownScreen(s);
    }
    let terminateOnLocked = null;
    // ---- link confirmation ---------------------------------------------------
    /** Show `overlay` as the one shell dialog; the renderer is inert until it closes. */
    function openDialog(overlay) {
        doc.body.appendChild(overlay);
        dialog = overlay;
        renderer?.setInert(true);
    }
    // Every close path (Cancel, Escape, Open/Save, a lock, a stop) comes through here.
    function closeDialog() {
        if (dialog)
            renderer?.setInert(false);
        dialog?.remove();
        dialog = null;
        // Cancel, Escape, a lock or a stop: the bytes are wiped and dropped (Save
        // takes them first).
        if (saveOffer)
            wipe(saveOffer);
        saveOffer = null;
    }
    /**
     * Ask before saving: the download starts only from a click on this shell-owned
     * dialog (outside the renderer iframe, so a compromised renderer cannot click
     * it), and so with user activation.
     */
    function confirmSave(bytes, rawName) {
        if (dialog) {
            wipe(bytes);
            return;
        } // never swap a dialog under the user's cursor: the bytes are dropped
        const name = saveFileName(rawName);
        const overlay = doc.createElement("div");
        overlay.className = "overlay";
        const box = doc.createElement("div");
        box.className = "dialog";
        box.setAttribute("role", "dialog");
        box.setAttribute("aria-modal", "true");
        box.setAttribute("aria-labelledby", "save-title");
        const h = doc.createElement("h2");
        h.id = "save-title";
        h.textContent = "Save this file?";
        const what = doc.createElement("p");
        what.className = "file";
        what.textContent = `Save \u201C${name}\u201D (${formatSize(bytes.byteLength)})?`;
        const note = doc.createElement("p");
        note.textContent = "It was sent in a message. Only open files you expect.";
        const row = doc.createElement("div");
        row.className = "actions";
        const cancel = doc.createElement("button");
        cancel.setAttribute("type", "button");
        cancel.className = "cancel";
        cancel.textContent = "Cancel";
        const save = doc.createElement("button");
        save.setAttribute("type", "button");
        save.className = "save";
        save.textContent = "Save";
        save.disabled = true;
        setTimeout(() => { save.disabled = false; }, LINK_OPEN_DELAY_MS);
        cancel.addEventListener("click", closeDialog);
        save.addEventListener("click", () => {
            if (save.disabled || dialog !== overlay)
                return;
            const b = saveOffer;
            saveOffer = null; // taken: closeDialog must not wipe them before the save
            closeDialog();
            if (b)
                saveBytes(b, name);
        });
        overlay.addEventListener("keydown", (e) => { if (e.key === "Escape")
            closeDialog(); });
        row.append(cancel, save);
        box.append(h, what, note, row);
        overlay.appendChild(box);
        openDialog(overlay);
        saveOffer = bytes;
        cancel.focus?.();
    }
    /**
     * Ask before a reset: a shell-owned dialog (a compromised renderer can neither
     * fill nor click it). The user types RESET; the input is never prefilled and
     * never autocompleted, and the button works only for exactly that text.
     */
    function confirmReset() {
        if (dialog)
            return;
        const overlay = doc.createElement("div");
        overlay.className = "overlay";
        const box = doc.createElement("div");
        box.className = "dialog";
        box.setAttribute("role", "dialog");
        box.setAttribute("aria-modal", "true");
        box.setAttribute("aria-labelledby", "reset-title");
        const h = doc.createElement("h2");
        h.id = "reset-title";
        h.textContent = "Reset signal-web data";
        const body = doc.createElement("p");
        body.textContent = "This deletes all signal-web messages, names and kept media from your vault. " +
            "Old data leaves the vault and its replicas at the vault's next compaction. " +
            "Afterwards, remove the old \u201Csignal-web\u201D entry under Settings \u203A Linked devices on your phone, then link again.";
        const label = doc.createElement("label");
        label.setAttribute("for", "reset-confirm");
        label.textContent = "Type RESET to confirm";
        const input = doc.createElement("input");
        input.id = "reset-confirm";
        input.setAttribute("type", "text");
        input.setAttribute("autocomplete", "off");
        input.setAttribute("autocapitalize", "off");
        input.setAttribute("autocorrect", "off");
        input.setAttribute("spellcheck", "false");
        input.setAttribute("maxlength", "16");
        // No value set: an empty field the user must type into.
        const row = doc.createElement("div");
        row.className = "actions";
        const cancel = doc.createElement("button");
        cancel.setAttribute("type", "button");
        cancel.className = "cancel";
        cancel.textContent = "Cancel";
        const reset = doc.createElement("button");
        reset.setAttribute("type", "button");
        reset.className = "danger";
        reset.textContent = "Reset";
        reset.disabled = true;
        input.addEventListener("input", () => { reset.disabled = input.value !== RESET_CONFIRM; });
        cancel.addEventListener("click", closeDialog);
        reset.addEventListener("click", () => {
            if (dialog !== overlay || input.value !== RESET_CONFIRM || screen !== "chats")
                return;
            closeDialog();
            toWorker({ t: "resetData", confirm: RESET_CONFIRM });
        });
        overlay.addEventListener("keydown", (e) => { if (e.key === "Escape")
            closeDialog(); });
        row.append(cancel, reset);
        box.append(h, body, label, input, row);
        overlay.appendChild(box);
        openDialog(overlay);
        input.focus?.();
    }
    function confirmLink(raw) {
        if (dialog)
            return; // never swap the URL under the user's cursor
        const u = confirmableUrl(raw);
        if (!u)
            return;
        const href = u.href; // serialized: punycode host, percent-encoded path
        const overlay = doc.createElement("div");
        overlay.className = "overlay";
        const box = doc.createElement("div");
        box.className = "dialog";
        box.setAttribute("role", "dialog");
        box.setAttribute("aria-modal", "true");
        box.setAttribute("aria-labelledby", "link-title");
        const h = doc.createElement("h2");
        h.id = "link-title";
        h.textContent = "Open this link?";
        const note = doc.createElement("p");
        note.textContent = "It was sent in a message. Check where it really goes before opening it.";
        const hostLabel = doc.createElement("p");
        hostLabel.className = "host";
        hostLabel.textContent = "Website: " + u.hostname;
        const full = doc.createElement("p");
        full.className = "url";
        full.textContent = href;
        const row = doc.createElement("div");
        row.className = "actions";
        const cancel = doc.createElement("button");
        cancel.setAttribute("type", "button");
        cancel.className = "cancel";
        cancel.textContent = "Cancel";
        const open = doc.createElement("button");
        open.setAttribute("type", "button");
        open.className = "open";
        open.textContent = "Open in new tab";
        open.disabled = true;
        setTimeout(() => { open.disabled = false; }, LINK_OPEN_DELAY_MS);
        cancel.addEventListener("click", closeDialog);
        open.addEventListener("click", () => {
            if (open.disabled || dialog !== overlay)
                return;
            closeDialog();
            env.openWindow(href);
        });
        overlay.addEventListener("keydown", (e) => { if (e.key === "Escape")
            closeDialog(); });
        row.append(cancel, open);
        box.append(h, note, hostLabel, full, row);
        overlay.appendChild(box);
        openDialog(overlay);
        cancel.focus?.();
    }
    // ---- routing ---------------------------------------------------------------
    function mount() {
        renderer?.destroy();
        renderer = env.mountRenderer(onRendererData);
        shownContent = false;
        renderer.post({ t: "release", version: release, channel, signer });
        if (refused)
            renderer.post({ t: "buildRefused", ...refused });
        applyTheme(true);
    }
    function toWorker(cmd) {
        worker?.post(cmd);
    }
    /** The file name of attachment `index` of a shown message (undefined: not addressable). */
    function shownAttachment(msgId, index) {
        if (screen !== "chats")
            return undefined;
        const atts = shownMsgs.get(msgId);
        return atts && atts.has(index) ? atts.get(index) : undefined;
    }
    /**
     * Save `bytes` as a file named `name` (already sanitized) from this (top) page, in
     * the save dialog's click handler; the bytes and the URL never reach the renderer.
     */
    function saveBytes(bytes, name) {
        const blob = new Blob([bytes], { type: "application/octet-stream" });
        wipe(bytes); // the Blob holds its own copy
        const url = objectUrls.create(blob);
        try {
            const a = doc.createElement("a");
            a.setAttribute("href", url);
            a.setAttribute("download", name);
            a.setAttribute("rel", "noopener");
            a.click(); // detached: never part of the page
        }
        finally {
            setTimeout(() => objectUrls.revoke(url), SAVE_REVOKE_MS);
        }
    }
    /** Room for another open? If not, tell the renderer (it may retry later). */
    function takeSlot(msgId, index) {
        if (inFlight() < MAX_ATTACHMENTS_IN_FLIGHT)
            return true;
        renderer?.post({ t: "attachmentError", msgId, index, code: "network" });
        return false;
    }
    function onAction(a) {
        switch (a.t) {
            case "retryPair":
                if (screen === "pair" && pairClosed) {
                    pairClosed = false;
                    toWorker({ t: "pair" });
                }
                return;
            case "confirmSas":
            case "cancelPairing":
                if (screen === "pair" && comparing && !pairClosed) {
                    if (a.t === "cancelPairing")
                        comparing = false;
                    toWorker({ t: a.t });
                }
                return;
            case "startLinking":
                if (screen === "link") {
                    // Absent: the default window; null (everything) is a choice, not absent.
                    toWorker({
                        t: "startLinking", deviceName: a.deviceName ?? env.deviceName, withHistory: a.withHistory ?? true,
                        historyDays: a.historyDays === undefined ? HISTORY_DAYS_DEFAULT : a.historyDays,
                    });
                }
                return;
            case "skipHistory":
                // Past the wait a skip would leave a half-done import (the core refuses too).
                if (screen === "chats" && historyPhase === "waiting")
                    toWorker({ t: a.t });
                return;
            case "stopHistory":
                if (screen === "chats")
                    toWorker({ t: a.t });
                return;
            case "resetData":
                if (screen === "chats")
                    confirmReset();
                return;
            case "markRead":
                // The renderer's word is not enough: this page itself must be shown.
                if (screen === "chats" && a.convId === openConv && doc.visibilityState === "visible") {
                    toWorker({ t: "markRead", convId: a.convId });
                }
                return;
            case "cancelAttachment":
                if (shownAttachment(a.msgId, a.index) !== undefined) {
                    toWorker({ t: "cancelAttachment", msgId: a.msgId, index: a.index });
                }
                return;
            case "openConversation":
                if (screen !== "chats" || !known.has(a.id))
                    return;
                openConv = a.id;
                shownMsgs.clear(); // the renderer shows only this conversation's messages now
                toWorker({ t: "openConversation", convId: a.id });
                return;
            case "loadMore":
                if (screen === "chats" && a.convId === openConv)
                    toWorker({ t: "loadMore", convId: a.convId, before: a.before });
                return;
            case "sendText":
                if (screen !== "chats" || a.convId !== openConv || groups.has(a.convId))
                    return;
                if (!takeSendToken()) {
                    renderer?.post({ t: "error", where: "send", code: "failed", message: "sending too fast, message dropped" });
                    return;
                }
                toWorker({ t: "sendText", convId: a.convId, text: a.text });
                return;
            case "lock":
                if (screen === "chats" || screen === "link")
                    toWorker({ t: "lock" });
                return;
            case "openLink":
                if (screen === "chats")
                    confirmLink(a.url);
                return;
            case "openAttachment": {
                const key = attKey(a.msgId, a.index);
                if (shownAttachment(a.msgId, a.index) === undefined || pendingViews.has(key))
                    return;
                if (!takeSlot(a.msgId, a.index))
                    return;
                pendingViews.add(key);
                toWorker({ t: a.t, msgId: a.msgId, index: a.index, purpose: "view" });
                return;
            }
            case "keepAttachment":
            case "unkeepAttachment":
                if (shownAttachment(a.msgId, a.index) === undefined)
                    return;
                toWorker({ t: a.t, msgId: a.msgId, index: a.index });
                return;
            case "saveAttachment": {
                // One save at a time: none while one is in flight or its dialog is open.
                const name = shownAttachment(a.msgId, a.index);
                if (name === undefined || pendingSaves.size > 0 || saveOffer !== null)
                    return;
                if (!takeSlot(a.msgId, a.index))
                    return;
                pendingSaves.set(attKey(a.msgId, a.index), name);
                toWorker({ t: "openAttachment", msgId: a.msgId, index: a.index, purpose: "save" });
                return;
            }
            case "setAutoKeep":
                if (screen === "chats" && known.has(a.convId))
                    toWorker({ t: "setAutoKeep", convId: a.convId, on: a.on });
                return;
            case "setTheme":
                // Applied once the worker reports the choice stored ("themeSetting").
                if (screen === "chats")
                    toWorker({ t: "setTheme", mode: a.mode });
                return;
            case "mediaBacklog":
                if (screen !== "chats" || backlogPending)
                    return;
                backlogPending = true;
                toWorker({ t: a.t });
                return;
            case "loadMedia":
                if (screen !== "chats" || loadPending)
                    return;
                loadPending = true;
                toWorker({ t: a.t, days: a.days, maxBytes: a.maxBytes });
                return;
            case "stopMediaLoad":
                if (screen !== "chats" || stopPending)
                    return;
                stopPending = true;
                toWorker({ t: a.t });
                return;
        }
    }
    function onRendererData(data) {
        if (stopped)
            return;
        const a = parseRendererAction(data);
        if (a)
            onAction(a);
    }
    function showState(state) {
        // A renderer that displayed message content never gets to show the pair
        // screen: start from a fresh srcdoc document (chat list, messages and
        // drafts are gone with the old one).
        // Locked: the stored setting no longer applies (before a fresh renderer is told).
        if (state === "pair")
            theme = "dark";
        if (state === "pair" && shownContent)
            mount();
        if (state === "pair") {
            pairClosed = false;
            applyTheme();
        }
        comparing = false;
        if (state === "chats" || state === "link")
            shownContent = true;
        if (state !== "chats") {
            closeDialog();
            forgetSession();
        }
        screen = state;
        renderer?.post({ t: "screen", screen: state });
        if (state === "pair" && pendingNotice) {
            const notice = pendingNotice;
            pendingNotice = null;
            renderer?.post({ t: "notice", notice });
        }
    }
    function onWorker(e) {
        switch (e.t) {
            case "state":
                showState(e.state);
                return;
            case "themeSetting":
                // Only an unlocked session has a stored setting.
                if (screen !== "chats" && screen !== "link")
                    return;
                theme = e.setting;
                applyTheme();
                return;
            case "unlinked":
                shownContent = true; // force a fresh renderer for the next screen
                pendingNotice = "unlinked";
                forgetSession();
                return;
            case "reset": {
                const notice = e.ok ? "reset" : "resetFailed";
                forgetSession();
                // The vault session may already have closed (pair screen shown): tell it now.
                if (screen === "pair")
                    renderer?.post({ t: "notice", notice });
                else {
                    shownContent = true;
                    pendingNotice = notice;
                }
                return;
            }
            case "messageRemoved":
                if (e.convId === openConv)
                    shownMsgs.delete(e.messageId);
                renderer?.post(e);
                return;
            case "historyProgress":
                historyPhase = e.phase;
                renderer?.post(e);
                return;
            case "historyAction":
                if (e.ok)
                    historyPhase = null;
                renderer?.post(e);
                return;
            case "historyHalted":
                // Nothing runs any more in this session: no skip to forward.
                historyPhase = null;
                renderer?.post(e);
                return;
            case "conversations":
                for (const c of e.items) {
                    known.add(c.id);
                    if (c.kind === "group")
                        groups.add(c.id);
                    else
                        groups.delete(c.id);
                }
                renderer?.post(e);
                return;
            case "pairOffer":
                if (screen === "pair")
                    renderer?.post(e);
                return;
            case "pairSas":
                if (screen !== "pair" || pairClosed)
                    return;
                comparing = true;
                renderer?.post(e);
                return;
            case "messages":
                if (e.convId === openConv) {
                    for (const m of e.items)
                        shownMsgs.set(m.id, new Map(m.attachments.map((x) => [x.index, x.fileName])));
                }
                renderer?.post(e);
                return;
            case "attachment": {
                const { purpose, ...u } = e;
                const key = attKey(e.msgId, e.index);
                if (purpose === "save") {
                    if (!pendingSaves.has(key)) {
                        wipe(e.bytes);
                        return;
                    }
                    const name = pendingSaves.get(key) ?? null;
                    pendingSaves.delete(key);
                    confirmSave(e.bytes, name);
                    return;
                }
                if (!pendingViews.delete(key))
                    return; // not asked for
                // Display: only for a message of the conversation the renderer shows (it
                // cannot make a URL for a closed view); anything else is dropped.
                if (shownAttachment(e.msgId, e.index) === undefined)
                    return;
                renderer?.post(u, [u.bytes]);
                return;
            }
            case "attachmentError": {
                const key = attKey(e.msgId, e.index);
                pendingSaves.delete(key);
                pendingViews.delete(key);
                if (shownAttachment(e.msgId, e.index) !== undefined)
                    renderer?.post(e);
                return;
            }
            case "mediaBacklog":
                backlogPending = false;
                renderer?.post(e);
                return;
            case "mediaLoadState":
                // The answer to a load or a Stop ("unreadable" also comes on its own after unlock).
                if (e.state === "stopped" || e.state === "stopFailed")
                    stopPending = false;
                else if (e.state !== "unreadable")
                    loadPending = false;
                renderer?.post(e);
                return;
            case "pairState":
                if (screen !== "pair")
                    return;
                if (e.state === "closed")
                    pairClosed = true;
                if (e.state !== "awaitingApproval")
                    comparing = false;
                renderer?.post(e);
                return;
            default:
                renderer?.post(e);
        }
    }
    function onWorkerData(data) {
        const e = parseWorkerEvent(data);
        if (!e)
            return;
        if (stopped) {
            if (e.t === "state" && e.state !== "chats" && e.state !== "link")
                terminateOnLocked?.();
            return;
        }
        onWorker(e);
    }
    // ---- boot --------------------------------------------------------------------
    let haveLock;
    try {
        haveLock = await env.acquireLock(() => stop("otherTab"));
    }
    catch {
        haveLock = false;
    }
    if (!haveLock) {
        stopped = true;
        ownScreen("otherTab");
        return handle;
    }
    try {
        const info = await env.checkIntegrity(() => stop("integrityAlert"), (why) => {
            refused = why;
            renderer?.post({ t: "buildRefused", ...why });
        });
        release = info.version;
        channel = info.channel;
        signer = info.signer;
        if (info.refused && !refused)
            refused = info.refused;
    }
    catch {
        stopped = true;
        ownScreen("integrityAlert");
        return handle;
    }
    if (stopped)
        return handle;
    doc.body.replaceChildren();
    mount();
    worker = env.spawnWorker(onWorkerData);
    return handle;
}
