// SPDX-License-Identifier: AGPL-3.0-only
// Shell logic (top page). Boots the core worker and the sandboxed renderer,
// routes the typed message set between them and enforces: one connected tab
// (Web Lock), app-code integrity (service worker watcher), confirmation of
// links. It never renders message content; the only untrusted string it
// shows is a link's URL in the confirmation dialog, as text, in punycode.
// Environment access is injected (ShellEnv) so this is testable; shell.ts
// provides the browser implementation.
import { COMPOSING_DEBOUNCE_MS, COMPOSING_MS, CORE_LOAD_FAILED_TEXT, HISTORY_DAYS_DEFAULT, LIMITS, REMOVE_REFUSED_TEXT, RESET_CONFIRM, isSendRefusal, parseRendererAction, parseWorkerEvent, rejectedSendBuffer, } from "./protocol.js";
import { formatSize } from "./bytes.js";
import { LOADING_TEXT, loadingIndicator } from "./loading.js";
import { SAVE_TEXT, isFileDangerous } from "./save.js";
import { DESKTOP_LAYOUT_ENV, NavHistory, layoutOf } from "./nav.js";
import { Notifier, allowedText, UNSUPPORTED_NOTIFY_ENV } from "./notifier.js";
import { VoiceController } from "./voice-controller.js";
/**
 * What the renderer is told when the core did not load: the worker could not be created, it
 * failed before its first state (its error or messageerror event), or no state came within
 * CORE_START_TIMEOUT_MS. A fixed core error, without the browser's details; the renderer
 * shows it in place of the startup "Loading..." (and a state that still comes recovers).
 */
export const WORKER_LOAD_FAILED = Object.freeze({
    t: "error", where: "core", code: "failed", message: CORE_LOAD_FAILED_TEXT,
});
/** A core that has reported no state by then is shown as not loaded (it may still come). */
export const CORE_START_TIMEOUT_MS = 60_000;
/** How long to wait for the worker to confirm a lock before terminating it. */
export const LOCK_GRACE_MS = 2000;
/** The link dialog's "Open" button is disabled this long (no click-through). */
export const LINK_OPEN_DELAY_MS = 500;
/** A permission request that has not answered by then is given up (no dialog). */
export const NOTIFY_ASK_TIMEOUT_MS = 60_000;
/** After "Not now", switching notifications on is ignored this long. */
export const NOTIFY_NOT_NOW_COOLDOWN_MS = 10_000;
/** sendText token bucket: a compromised renderer cannot flood the network. */
export const SEND_RATE_PER_S = 5;
export const SEND_BURST = 5;
/**
 * navPush/navBack token bucket: far above a user's taps (the renderer reports net changes),
 * and well below the browser's own history-call budget, so it never drops calls silently.
 */
export const NAV_RATE_PER_S = 10;
export const NAV_BURST = 20;
/**
 * Chats whose shown message ids (reply targets) and member handles (mention targets) the shell
 * remembers, most recent first: an attachment reply or mention queued in one chat may be sent
 * after another was opened (the send queue survives a chat switch).
 */
export const TARGET_CHATS = 16;
/** Reply targets remembered per chat (the oldest go first). */
export const TARGET_IDS = 10_000;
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
/**
 * At most one "pictures" request per this many ms reaches the worker (trailing coalesce: the
 * latest request inside a window is sent when it closes).
 */
export const PICTURES_INTERVAL_MS = 250;
/** Attachment opens (views plus saves) the shell lets be in flight at once. */
export const MAX_ATTACHMENTS_IN_FLIGHT = 4;
/** How long a save's blob URL lives after the click (Firefox and Safari need a moment). */
export const SAVE_REVOKE_MS = 1000;
/** After a save notice closes, no notice opens again for this long (a renderer cannot keep one up). */
export const SAVE_NOTICE_COOLDOWN_MS = 1500;
/** Longest saved file name (code points). */
export const MAX_FILE_NAME = 120;
// Path separators, characters Windows refuses, control (C0, DEL, C1) and format
// characters (bidi overrides and isolates, ALM, LRM/RLM, zero-width), line and
// paragraph separators.
/** Zero shell-owned attachment bytes that are no longer needed. */
function wipe(b) {
    new Uint8Array(b).fill(0);
}
/** Zero a file the renderer sent that is not forwarded (a detached buffer holds nothing). */
function wipeSend(b) {
    try {
        wipe(b);
    }
    catch {
        // Detached: its bytes are gone already.
    }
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
/** The shell's own screens: title, text and the card's tone (trusted, static text). */
const OWN_SCREENS = {
    otherTab: ["signal-web is open in another tab",
        "Only one tab can be connected at a time. Close this tab and use the other one.", "warn"],
    integrityAlert: ["App code could not be verified",
        "The app was not served by the verifying service worker, or a service worker update did not match the signed release. Do not pair with your vault. Close all signal-web tabs and report this.", "danger"],
    newBuild: ["Loading the new build",
        "signal-web is resetting on this device. The installer opens next; then pair with your vault again.", "warn"],
    newBuildFailed: ["The new build could not be loaded",
        "This install could not be removed. Clear this site's data in your browser's settings, then reload this page.", "danger"],
};
export async function startShell(env) {
    const { doc } = env;
    let screen = null;
    let stopped = false; // otherTab / integrityAlert / newBuild: final
    let lockLost = false; // the connection lock went to another tab
    let worker = null;
    let renderer = null;
    /** Renderers told to "wipe" and not yet destroyed (ownScreen keeps their hidden frames). */
    const retiring = new Set();
    let release = 0;
    let channel = "release";
    let refused = null; // an update was refused (and why)
    let signer = ""; // fingerprint of the installed build's signer
    let pairClosed = false; // the vault session ended: a retry is allowed
    // A resetData went to the current worker and its "reset" answer has not come. Lock and the
    // reset's wipe are not serialised, so its end may leave the vault partly wiped: a terminate
    // meanwhile says resetFailed at once; a session that ends (or starts) without the answer
    // waits LOCK_GRACE_MS for it (`resetWait`), then says resetFailed. Said once.
    let resetInFlight = false;
    let resetWait = null;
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
    // Group chats and whether each may send (the worker's sendState): a send is only
    // forwarded to a group whose state is "ok" (the core checks it once more).
    const groups = new Map();
    let openConv = null;
    // Calls (facts 12.8): the worker's latest `ringing` list (`ringsAll`), and what of it the
    // renderer and the notifier were last given (`rings`: known chats only, on the chats screen).
    // A Decline passes only for a chat of `rings`. Memory only; a lock or screen change empties both.
    let ringsAll = [];
    let rings = [];
    // Typing indicators, Desktop's draft path (facts 11.2): the renderer's latest report waits for
    // COMPOSING_DEBOUNCE_MS without another (`composingDraft`, `composingTimer`); then "has text"
    // goes at most once per COMPOSING_MS with a trailing call (`composingAt`, `composingTrailing`),
    // and "empty" once after a forwarded "has text" (`composingText`). Known chats only; forgotten
    // with the session.
    let composingAt = Number.NEGATIVE_INFINITY;
    const composingText = new Set();
    let composingDraft = null;
    let composingTimer = null;
    let composingTrailing = null;
    let composingTrailingConv = null;
    // The open group may have its state refreshed once per open, and once more each time
    // the worker reports it "unavailable" (its Retry); a renderer cannot make the core
    // fetch repeatedly.
    let refreshAllowed = false;
    // Group messages with a retryGroupSend forwarded and not answered yet (retryDone).
    const retrying = new Set();
    // Text sends forwarded with a token and not answered yet: token -> conversation (at most
    // LIMITS.pendingTexts). Only these answers reach the renderer, once each; forgotten with the
    // renderer (retire) and the session.
    const textTokens = new Map();
    // Messages of the open conversation the renderer was given: id -> file name and declared
    // size per attachment index. Attachment actions may only name these.
    const shownMsgs = new Map();
    // Those of them last shown as our failed message (a direct chat's Retry may name only these).
    const shownFailed = new Set();
    // Per chat (at most TARGET_CHATS, the latest used last): the message ids the renderer was
    // given while it was open (at most TARGET_IDS each), the only ids a reply may quote; and the
    // member handles of the latest "members" answer for it, the only handles a mention may name.
    const replyIds = new Map();
    const handles = new Map();
    // Groups with a "members" request forwarded and not answered yet (one per chat).
    const membersPending = new Set();
    // One "members" request per chat open (a renderer cannot mint handles at will), and at most
    // one per PICTURES_INTERVAL_MS across chats: a request inside the window waits in
    // `membersWaiting` and goes when it closes, if its chat is still the open one.
    let membersAsked = false;
    let membersTimer = null;
    let membersWaiting = null;
    // Every open the shell asks of the worker has its own number (`seq`), echoed in its answer:
    // an answer belongs to the request that caused it, never to a later one for the same key.
    let openSeq = 0;
    // Saves asked for and not yet answered: key(msgId, index) -> file name and request. Opening
    // another conversation, a lock or an unlink forgets them (their late bytes are wiped).
    const pendingSaves = new Map();
    // Displays asked for and not yet answered: key(msgId, index) -> request.
    const pendingViews = new Map();
    // Saves dropped (a chat switch) whose open the worker still runs, by
    // request. Each keeps its slot until the worker answers it (bytes, or an error tagged
    // "save"); a lock forgets them (the worker answers nothing of an old session).
    const droppedSaves = new Set();
    // Keeps and unkeeps forwarded and not answered yet (keepDone): key -> how many. At most
    // MAX_ATTACHMENTS_IN_FLIGHT in all (a renderer cannot queue up downloads in the core).
    const pendingKeeps = new Map();
    let keepCount = 0;
    const inFlight = () => pendingSaves.size + pendingViews.size + droppedSaves.size;
    /** Stop waiting for the save of `key` (if asked): its slot stays taken until the answer. */
    const dropSave = (key) => {
        const p = pendingSaves.get(key);
        if (p === undefined)
            return;
        pendingSaves.delete(key);
        droppedSaves.add(p.seq);
    };
    /** Ask the worker to open attachment `index` of `msgId` for `purpose`; returns its request. */
    const askOpen = (msgId, index, purpose) => {
        const seq = ++openSeq;
        toWorker({ t: "openAttachment", msgId, index, purpose, seq });
        return seq;
    };
    // Media picker requests forwarded and not answered yet: at most one of each kind in
    // flight (a renderer cannot queue up work in the core).
    let backlogPending = false;
    let loadPending = false;
    let stopPending = false;
    // The conversation whose attachment send was forwarded and not answered yet (done or
    // failed): one send at a time across all conversations.
    let sendingConv = null;
    // The renderer's latest "pictures" request, filtered to known ids: a "picture" is passed
    // on only for these (on the chats screen); anything else is zero-filled and dropped.
    let pictureIds = new Set();
    // The pictures window: open while `picturesTimer` runs; the latest request inside it
    // (filtered) waits in `picturesPending` until it closes.
    let picturesTimer = null;
    let picturesPending = null;
    // Bytes waiting in the save dialog for the user's click (dropped with the dialog).
    let saveOffer = null;
    // Blob URLs of saves not revoked yet (a lock revokes them at once).
    const saveUrls = new Set();
    // The open save notice (it is `dialog` then), and when a notice was last closed (none again
    // within SAVE_NOTICE_COOLDOWN_MS).
    let noticeDialog = null;
    let noticeClosedAt = -Infinity;
    const attKey = (msgId, index) => JSON.stringify([msgId, index]);
    const objectUrls = env.objectUrls ?? {
        create: (b) => URL.createObjectURL(b),
        revoke: (u) => URL.revokeObjectURL(u),
    };
    // ---- notifications ---------------------------------------------------------
    // Fixed text only (notifier.ts). The chat to open on a click stays in the notifier's memory;
    // the click opens it only if it is still a known conversation on the chats screen.
    const notifyEnv = env.notify ?? UNSUPPORTED_NOTIFY_ENV;
    const notifier = new Notifier(notifyEnv, () => {
        const c = notifier.clickedChat();
        if (c !== null && !stopped && screen === "chats" && known.has(c))
            renderer?.post({ t: "openChat", convId: c });
    }, () => {
        // The browser would not show it (e.g. Android without a service worker): fail closed,
        // so the vault, the notifier and the switch agree (off), and say so, once. Switching on
        // again stores nothing for the rest of this session.
        showFailed = true;
        if (stopped || screen !== "chats")
            return;
        turnNotifyOff();
        renderer?.post({ t: "notifyUnsupported" });
    }, () => openConv);
    // The stored setting reported for this session (null: none yet); told to the renderer on chats.
    let notifyOn = null;
    // What notifications show in this session (facts 6.13; "count" until the worker reports it).
    // The shell enforces it on every text the worker hands over: nothing the setting does not
    // allow reaches the OS.
    let notifyContent = "count";
    let notifyContentReported = false;
    // The emoji recents and default skin tone of this session (facts 6.14; null until reported).
    let emojiPrefs = null;
    // A permission request is in flight (one at a time); `notifyAsk` ties its answer to a session.
    let notifyAsking = false;
    let notifyAsk = 0;
    let askTimer = null; // the in-flight request's timeout
    // When the user last picked "Not now" (null: never): switching on is ignored for a while.
    let notNowAt = null;
    // The fail-closed "setNotify off" went to the worker this session (at most once: a worker
    // whose store fails re-posts on, which must not loop).
    let failClosedSent = false;
    // A notification could not be shown this session (survives turning off).
    let showFailed = false;
    const forgetSession = () => {
        failClosedSent = false;
        showFailed = false;
        notifier.clear();
        notifyOn = null;
        notifyContent = "count";
        notifyContentReported = false;
        emojiPrefs = null;
        notifyAsking = false;
        notifyAsk++;
        if (askTimer !== null)
            notifyEnv.clearTimer(askTimer);
        askTimer = null;
        notNowAt = null;
        historyPhase = null;
        // Calls: the renderer that showed the bar is told before it goes, and the notification closes
        // with the notifier's clear() above.
        if (rings.length > 0)
            renderer?.post({ t: "ringing", calls: [] });
        ringsAll = [];
        rings = [];
        known.clear();
        groups.clear();
        retrying.clear();
        textTokens.clear();
        openConv = null;
        composingAt = Number.NEGATIVE_INFINITY;
        composingText.clear();
        composingDraft = null;
        if (composingTimer !== null)
            clearTimeout(composingTimer);
        composingTimer = null;
        if (composingTrailing !== null)
            clearTimeout(composingTrailing);
        composingTrailing = null;
        composingTrailingConv = null;
        refreshAllowed = false;
        shownMsgs.clear();
        shownFailed.clear();
        replyIds.clear();
        handles.clear();
        membersPending.clear();
        membersAsked = false;
        membersWaiting = null;
        if (membersTimer !== null)
            clearTimeout(membersTimer);
        membersTimer = null;
        pendingSaves.clear();
        droppedSaves.clear();
        pendingKeeps.clear();
        keepCount = 0;
        for (const u of saveUrls)
            objectUrls.revoke(u);
        saveUrls.clear();
        pendingViews.clear();
        backlogPending = false;
        loadPending = false;
        stopPending = false;
        sendingConv = null;
        voice.forget();
        pictureIds = new Set();
        picturesPending = null;
        if (picturesTimer !== null)
            clearTimeout(picturesTimer);
        picturesTimer = null;
    };
    const now = env.now ?? (() => performance.now());
    let tokens = SEND_BURST;
    let refilledAt = now();
    const takeSendToken = () => {
        const t = now();
        tokens = Math.min(SEND_BURST, tokens + (Math.max(0, t - refilledAt) / 1000) * SEND_RATE_PER_S);
        refilledAt = t;
        if (tokens < 1)
            return false;
        tokens -= 1;
        return true;
    };
    let navTokens = NAV_BURST;
    let navRefilledAt = now();
    /** `cost`: the history calls it will make (a dialog's entry: its push and its go back). */
    const takeNavToken = (cost = 1) => {
        const t = now();
        navTokens = Math.min(NAV_BURST, navTokens + (Math.max(0, t - navRefilledAt) / 1000) * NAV_RATE_PER_S);
        navRefilledAt = t;
        if (navTokens < cost)
            return false;
        navTokens -= cost;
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
    // ---- layout --------------------------------------------------------------------
    // The shell decides the layout (phone, tablet or desktop) from its own window's queries
    // and tells the renderer: one source of truth for its CSS and the shell's history rules.
    const layoutEnv = env.layout ?? DESKTOP_LAYOUT_ENV;
    let layout = layoutOf((q) => layoutEnv.matches(q));
    /** The shell's own page (its dialogs become bottom sheets): the attribute in phone and tablet only. */
    function markLayout() {
        if (layout.mode === "desktop")
            delete doc.documentElement.dataset.layout;
        else
            doc.documentElement.dataset.layout = layout.mode;
    }
    markLayout();
    // One subscription for the page's lifetime (startShell runs once per page): never unsubscribed.
    layoutEnv.onChange(() => {
        const next = layoutOf((q) => layoutEnv.matches(q));
        if (next.mode === layout.mode && next.touch === layout.touch)
            return;
        const wasDesktop = layout.mode === "desktop";
        layout = next;
        markLayout();
        // An open shell dialog gets its entry again (the switch to desktop dropped it).
        if (wasDesktop && layout.mode !== "desktop" && dialog)
            nav?.pushDialog();
        // Desktop has no entries: back to the base (the renderer keeps its chat open). Phone <->
        // tablet keeps them.
        if (layout.mode === "desktop")
            nav?.collapse();
        renderer?.post({ t: "layout", ...layout });
        refreshMic(); // its place is the layout's (R3)
    });
    // ---- history: the back chain (phone and tablet) ---------------------------------------
    // The shell owns `history` (nav.ts): the renderer reports the levels it opens and closes, a
    // shell dialog adds its own entry on top, and a user back tells the renderer the level it
    // landed on. Only on the chats screen in phone and tablet; collapsed to the base entry on
    // lock, on desktop and when the chats screen goes.
    const nav = env.history
        ? new NavHistory(env.history, (level) => {
            if (screen === "chats" && !stopped)
                renderer?.post({ t: "navLevel", level });
        }, () => cancelDialog())
        : null;
    nav?.start();
    /** The renderer's nav reports count only where history is used. */
    const navInUse = () => screen === "chats" && !stopped && layout.mode !== "desktop";
    /** Locked (or never unlocked): dark. */
    function themeToDefault() {
        theme = "dark";
        applyTheme();
    }
    applyTheme();
    // ---- shell-owned screens (trusted, static text) --------------------------
    function ownScreen(s) {
        screen = s;
        const [title, text, tone] = OWN_SCREENS[s];
        const card = doc.createElement("section");
        card.className = "shell-card " + tone;
        card.setAttribute("role", "alert");
        const h = doc.createElement("h1");
        h.textContent = title;
        const p = doc.createElement("p");
        p.textContent = text;
        card.append(h, p);
        closeDialog();
        // A retired renderer's hidden frame stays until its deferred destroy (it is wiping). It
        // is never detached, not even briefly: moving an iframe out of the document destroys
        // its page (and the wipe with it). Only the other children are removed.
        const kept = (n) => retiring.size > 0 && n.nodeName === "IFRAME" && n.hidden;
        for (const n of Array.from(doc.body.childNodes))
            if (!kept(n))
                n.remove();
        doc.body.prepend(card);
    }
    /**
     * End the session for good and show the shell's screen `s`. Resolves once the worker is
     * terminated: on its locked state (terminateOnLocked), after LOCK_GRACE_MS, or at once when
     * there is none (and at once when already stopped). Only "newBuild" waits for it.
     */
    function stop(s) {
        if (stopped) {
            if (s === "integrityAlert")
                ownScreen(s); // an alert always wins
            return Promise.resolve();
        }
        stopped = true;
        clearLockTimer();
        retire();
        // Nothing of the session stays in the stopped shell (ids, pending pictures, timers).
        forgetSession();
        themeToDefault();
        const w = worker;
        let gone = Promise.resolve();
        if (w) {
            w.post({ t: "lock" });
            gone = new Promise((resolve) => {
                const t = setTimeout(() => { w.terminate(); resolve(); }, LOCK_GRACE_MS);
                terminateOnLocked = () => { clearTimeout(t); w.terminate(); resolve(); };
            });
        }
        ownScreen(s);
        return gone;
    }
    let terminateOnLocked = null;
    // ---- link confirmation ---------------------------------------------------
    /**
     * Show `overlay` as the one shell dialog; the renderer is inert until it closes. `cancel`:
     * what a back does to it (default: closeDialog, its Cancel). Phone and tablet: its own entry.
     */
    function openDialog(overlay, cancel = null, userOpened = false) {
        doc.body.appendChild(overlay);
        dialog = overlay;
        dialogCancel = cancel;
        renderer?.setInert(true);
        // A dialog the renderer asked for takes its entry from the nav budget too (over it, the
        // dialog opens without one, and a back leaves its level instead of cancelling it). One the
        // user opened on the shell's own control (the voice strip) always has its entry.
        if (layout.mode !== "desktop" && nav && (userOpened || takeNavToken(2)))
            nav.pushDialog();
        refreshMic();
    }
    /** What a back does to the dialog; `false`: it stays (the browser steps forward to its entry again). */
    let dialogCancel = null;
    /** A back is closing the dialog: its entry is gone already (no second history step). */
    let closingFromHistory = false;
    /** The worker was terminated under the open voice strip: its close forces the locked view. */
    let lockOnDialogClose = false;
    /** A user back removed the dialog's entry: its Cancel ("Not now" for notifications). */
    function cancelDialog() {
        if (!dialog)
            return;
        closingFromHistory = true;
        try {
            const stays = (dialogCancel ?? closeDialog)();
            if (stays === false && dialog) {
                // It stays: the back took its entry, so the browser steps forward to it again (never a
                // push from popstate: Chrome's back button would then skip the entry below, facts 10.6).
                nav?.keepDialog();
                return;
            }
            if (dialog)
                closeDialog();
        }
        finally {
            closingFromHistory = false;
        }
    }
    // Every close path (Cancel, Escape, Open/Save, a back, a lock, a stop) comes through here.
    function closeDialog() {
        if (dialog && !closingFromHistory)
            nav?.closeDialog();
        dialogCancel = null;
        if (dialog)
            renderer?.setInert(false);
        dialog?.remove();
        const closed = dialog;
        dialog = null;
        // A notice closed: none again for SAVE_NOTICE_COOLDOWN_MS (a renderer cannot keep one up).
        if (closed !== null && closed === noticeDialog)
            noticeClosedAt = Date.now();
        noticeDialog = null;
        // Cancel, Escape, a lock or a stop: the bytes are wiped and dropped (Save
        // takes them first).
        if (saveOffer)
            wipe(saveOffer);
        saveOffer = null;
        // The voice strip closed (Cancel, Discard, OK, Send, Escape, a back, a lock, a stop): the
        // recorder stops and what it kept is zero-filled.
        if (closed !== null)
            voice.closed(closed);
        // The worker was terminated under the strip's error: a dead core serves nothing, so its
        // close (OK, Escape, a back) shows the locked view (every pending set goes with it).
        if (closed !== null && lockOnDialogClose) {
            lockOnDialogClose = false;
            forceLock();
            return;
        }
        refreshMic();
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
        cancel.textContent = SAVE_TEXT.cancel;
        const save = doc.createElement("button");
        save.setAttribute("type", "button");
        save.className = "save";
        save.textContent = SAVE_TEXT.save;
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
    /** A shell notice about a save that will not happen (fixed text only), with Close. */
    function saveNotice(text) {
        if (dialog || Date.now() - noticeClosedAt < SAVE_NOTICE_COOLDOWN_MS)
            return;
        const overlay = doc.createElement("div");
        overlay.className = "overlay";
        const box = doc.createElement("div");
        box.className = "dialog";
        box.setAttribute("role", "alertdialog");
        box.setAttribute("aria-modal", "true");
        box.setAttribute("aria-labelledby", "save-note-text");
        const p = doc.createElement("p");
        p.id = "save-note-text";
        p.textContent = text;
        const row = doc.createElement("div");
        row.className = "actions";
        const close = doc.createElement("button");
        close.setAttribute("type", "button");
        close.className = "cancel";
        close.textContent = SAVE_TEXT.close;
        close.addEventListener("click", closeDialog);
        overlay.addEventListener("keydown", (e) => { if (e.key === "Escape")
            closeDialog(); });
        row.appendChild(close);
        box.append(p, row);
        overlay.appendChild(box);
        openDialog(overlay);
        noticeDialog = overlay;
        close.focus?.();
    }
    /**
     * Reset with no worker: the locked view, saying the reset failed. A defensive check only: no
     * path reaches it (with chats shown and no dialog open the worker is never null; the one
     * termination that keeps chats shown does so under the open voice strip, and its close locks).
     */
    function resetWithoutWorker() {
        forceLock();
        tellNotice("resetFailed");
    }
    /**
     * Ask before a reset: a shell-owned dialog (a compromised renderer can neither
     * fill nor click it). The user types RESET; the input is never prefilled and
     * never autocompleted, and the button works only for exactly that text. A worker that was
     * slow to start or reported an error is still asked. With no worker (worker === null, a
     * defensive check no path reaches: resetWithoutWorker) nothing is sent and the locked view
     * says the reset failed.
     */
    function confirmReset() {
        if (dialog)
            return;
        if (!worker) {
            resetWithoutWorker();
            return;
        }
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
            if (!worker) {
                resetWithoutWorker();
                return;
            }
            resetInFlight = true;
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
    // ---- load new build ----------------------------------------------------------
    /**
     * "Load new build" is offered only here, decided by the shell alone: in the tab that holds the
     * connection lock (not stopped), on a CI install whose update the service worker refused for
     * another signer or channel, with the browser's reset wired. Never on an owner release, never
     * for a plain ("failed") refusal. Checked on the renderer's action and again on the confirm.
     */
    function newBuildAllowed() {
        return !stopped && channel === "ci-ephemeral" && refused?.kind === "mismatch" &&
            env.resetInstall !== undefined && env.openInstaller !== undefined;
    }
    /** The renderer asked for "Load new build": the shell's own confirmation, as confirmLink. */
    function confirmNewBuild() {
        if (dialog || !newBuildAllowed())
            return;
        const overlay = doc.createElement("div");
        overlay.className = "overlay";
        const box = doc.createElement("div");
        box.className = "dialog";
        box.setAttribute("role", "dialog");
        box.setAttribute("aria-modal", "true");
        box.setAttribute("aria-labelledby", "newbuild-title");
        const h = doc.createElement("h2");
        h.id = "newbuild-title";
        h.textContent = "Load the build this server offers now?";
        const body = doc.createElement("p");
        body.textContent = "signal-web resets on this device and you pair with your vault again.";
        const row = doc.createElement("div");
        row.className = "actions";
        const cancel = doc.createElement("button");
        cancel.setAttribute("type", "button");
        cancel.className = "cancel";
        cancel.textContent = "Cancel";
        const load = doc.createElement("button");
        load.setAttribute("type", "button");
        load.className = "danger";
        load.textContent = "Load new build";
        load.disabled = true;
        setTimeout(() => { load.disabled = false; }, LINK_OPEN_DELAY_MS);
        cancel.addEventListener("click", closeDialog);
        load.addEventListener("click", () => {
            if (load.disabled || dialog !== overlay)
                return;
            closeDialog();
            // The refusal may have changed, or the tab stopped, while the dialog was open.
            if (newBuildAllowed())
                void loadNewBuild();
        });
        overlay.addEventListener("keydown", (e) => { if (e.key === "Escape")
            closeDialog(); });
        row.append(cancel, load);
        box.append(h, body, row);
        overlay.appendChild(box);
        openDialog(overlay);
        cancel.focus?.();
    }
    /**
     * End the session (as a lock does), then remove this install, then open the installer. Runs
     * once: stop() makes the shell final, so no second confirm or action gets here.
     * - An integrity alert wins at every step: one during the session's end keeps the install
     *   (the pinned service worker is what protects the user); one during the reset stops it
     *   before its next unregister (`proceed`; one already in flight cannot be cancelled) and
     *   keeps its screen (no installer, no newBuildFailed).
     * - A connection lock lost during the session's end shows otherTab and keeps the install;
     *   once the reset has started it runs to its end.
     * - A reset that did not fully succeed (false or a rejection) shows newBuildFailed and stays.
     */
    async function loadNewBuild() {
        const resetInstall = env.resetInstall;
        const openInstaller = env.openInstaller;
        // A function, not a narrowed read: an alert may come while each step is awaited.
        const alerted = () => screen === "integrityAlert";
        await stop("newBuild");
        if (alerted())
            return;
        if (lockLost) {
            ownScreen("otherTab");
            return;
        }
        let ok = false;
        try {
            ok = (await resetInstall(() => !alerted())) === true;
        }
        catch {
            ok = false;
        }
        if (alerted())
            return;
        if (ok)
            openInstaller();
        else
            ownScreen("newBuildFailed");
    }
    /**
     * The browser refused to ask from the renderer's click (or did not decide): ask once more
     * from a click on this shell-owned dialog. "Allow" asks again; "Not now" changes nothing.
     * Whatever "Allow" brings, no further dialog opens for this switch click.
     */
    function confirmNotify() {
        if (dialog) {
            reportNotify();
            return;
        }
        const overlay = doc.createElement("div");
        overlay.className = "overlay";
        const box = doc.createElement("div");
        box.className = "dialog";
        box.setAttribute("role", "dialog");
        box.setAttribute("aria-modal", "true");
        box.setAttribute("aria-labelledby", "notify-title");
        const h = doc.createElement("h2");
        h.id = "notify-title";
        h.textContent = "Allow notifications?";
        const row = doc.createElement("div");
        row.className = "actions";
        const cancel = doc.createElement("button");
        cancel.setAttribute("type", "button");
        cancel.className = "cancel";
        cancel.textContent = "Not now";
        const allow = doc.createElement("button");
        allow.setAttribute("type", "button");
        allow.className = "allow";
        allow.textContent = "Allow";
        const notNow = () => {
            if (dialog !== overlay)
                return;
            notNowAt = notifyEnv.now();
            closeDialog();
            reportNotify();
        };
        cancel.addEventListener("click", notNow);
        allow.addEventListener("click", () => {
            if (dialog !== overlay || screen !== "chats" || stopped)
                return;
            closeDialog();
            askNotify(false); // in this click's user activation
        });
        overlay.addEventListener("keydown", (e) => { if (e.key === "Escape")
            notNow(); });
        row.append(cancel, allow);
        box.append(h, row);
        overlay.appendChild(box);
        openDialog(overlay, notNow);
        cancel.focus?.();
    }
    /**
     * What the setting allows of the worker's text: nothing for "count" (the fixed text), the
     * title with the fixed body for "name", both for "message". The notifier applies the
     * setting in force again when it shows it (a stricter one may come meanwhile).
     */
    function allowedShellText(title, body) {
        if (title === undefined || body === undefined)
            return null;
        return allowedText(notifyContent, { title, body });
    }
    /** The stored setting for the renderer; on but not allowed (revoked meanwhile): blocked too. */
    function postNotifySetting(on) {
        const p = notifyEnv.permission();
        if (on && p !== "granted") {
            failClosed(p);
            return;
        }
        renderer?.post({ t: "notifySetting", on });
    }
    /**
     * Stored on, but the browser no longer allows it: fail closed (stored off). "default"
     * (reset to ask) is no block: no note, a click on the switch prompts.
     */
    function failClosed(p) {
        turnNotifyOff();
        if (p !== "default")
            renderer?.post({ t: "notifyBlocked" });
    }
    /**
     * Off everywhere at once: the notifier now, the switch, and the vault (the worker confirms)
     * at most once per session; after that, off locally only.
     */
    function turnNotifyOff() {
        notifyOn = false;
        notifier.setEnabled(false);
        if (!failClosedSent) {
            failClosedSent = true;
            toWorker({ t: "setNotify", on: false });
        }
        renderer?.post({ t: "notifySetting", on: false });
    }
    /** A switch-on that ends here: the bell waits for an answer, so give it the setting in force. */
    function reportNotify() {
        renderer?.post({ t: "notifySetting", on: notifyOn ?? false });
    }
    /** Notifications switched on: send it once the permission is granted, else say why not. */
    function enableNotify() {
        // A stale "on" the browser no longer allows: fail closed first.
        const now = notifyEnv.permission();
        if (notifyOn === true && now !== "granted") {
            failClosed(now);
            return;
        }
        // This browser could not show one this session: store nothing.
        if (showFailed) {
            renderer?.post({ t: "notifyUnsupported" });
            renderer?.post({ t: "notifySetting", on: false });
            return;
        }
        // Just declined, or asking already: ignored, and the renderer told the setting in force,
        // so its bell never waits for an answer. A renderer cannot reopen the dialog in a loop.
        // A clock set back (negative age) is no cooldown.
        const d = notNowAt === null ? -1 : notifyEnv.now() - notNowAt;
        if (notifyAsking || (d >= 0 && d < NOTIFY_NOT_NOW_COOLDOWN_MS)) {
            reportNotify();
            return;
        }
        const p = notifyEnv.permission();
        if (p === "granted") {
            toWorker({ t: "setNotify", on: true });
            return;
        }
        if (p === "unsupported") {
            renderer?.post({ t: "notifyBlocked" });
            return;
        }
        askNotify(true);
    }
    /**
     * Ask the browser now (called straight from a click, so its user activation holds).
     * "granted" sends the setting, "denied" shows the blocked note; a refusal or "default"
     * opens the shell's dialog only if `dialogNext` (the first ask of a switch click).
     */
    function askNotify(dialogNext) {
        if (notifyAsking)
            return;
        notifyAsking = true;
        const ask = ++notifyAsk;
        // A browser that never answers: give up quietly (no dialog), so the switch works again.
        const timeout = notifyEnv.setTimer(() => {
            if (ask !== notifyAsk)
                return;
            askTimer = null;
            notifyAsk++; // its late answer is dropped
            notifyAsking = false;
            // The bell stops waiting.
            if (!stopped && screen === "chats")
                reportNotify();
        }, NOTIFY_ASK_TIMEOUT_MS);
        askTimer = timeout;
        const settle = (r) => {
            // An earlier session's (or a timed-out) answer.
            if (ask !== notifyAsk || stopped || screen !== "chats")
                return;
            notifyEnv.clearTimer(timeout);
            askTimer = null;
            notifyAsking = false;
            if (r === "granted")
                toWorker({ t: "setNotify", on: true });
            else if (r === "denied")
                renderer?.post({ t: "notifyBlocked" });
            else if (dialogNext)
                confirmNotify();
            else
                reportNotify();
        };
        let req;
        try {
            req = notifyEnv.request();
        }
        catch {
            req = Promise.reject(new Error("refused"));
        }
        req.then((r) => settle(r), () => settle(null));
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
    // ---- voice notes (shell-owned: voice-controller.ts) --------------------------------
    // The shell records, draws every control and sends; the renderer only offers its Send slot
    // (voiceSlot) and learns voiceState (R3, R4, R5, R12).
    const voice = new VoiceController({
        doc,
        env: env.voice ?? null,
        now,
        objectUrls,
        layout: () => layout.mode,
        openChat: () => (!stopped && screen === "chats" && renderer !== null ? openConv : null),
        known: (convId) => known.has(convId),
        dialogOpen: () => dialog !== null,
        // The user opened it: its history entry takes nothing of the renderer's nav budget.
        openDialog: (el, onBack) => openDialog(el, () => (onBack() ? false : closeDialog()), true),
        closeDialog: () => closeDialog(),
        isDialog: (el) => dialog === el,
        sendBusy: () => sendingConv !== null,
        replyOk: (convId, replyTo) => replyOk(convId, replyTo),
        post: (cmd, transfer) => {
            const w = worker;
            if (!w || stopped || screen !== "chats")
                return false;
            try {
                w.post(cmd, transfer);
            }
            catch {
                return false;
            }
            sendingConv = cmd.convId;
            return true;
        },
        toRenderer: (u) => renderer?.post(u),
    });
    const refreshMic = () => voice.refreshMic();
    // ---- routing ---------------------------------------------------------------
    /**
     * Take the current renderer out of use: it is told to "wipe" (zero-fill its drafts, send
     * queue and retry copies), hidden and no longer heard at once, and destroyed in a later
     * task so the wipe can run first. Its pagehide handler wipes too (best effort).
     */
    function retire() {
        voice.resetRenderer(); // the strip and the recorder go with the renderer it was for
        nav?.collapse(); // nothing of its levels stays in the history
        notifier.clear(); // a lock, a stop or a remount: nothing stays shown or clickable
        textTokens.clear(); // a later answer is for a renderer that is gone
        const old = renderer;
        renderer = null;
        // Calls: the bar and markers go with the renderer (a fresh one is told the next list).
        const rang = rings.length > 0;
        ringsAll = [];
        rings = [];
        if (!old)
            return;
        try {
            if (rang)
                old.post({ t: "ringing", calls: [] });
            old.post({ t: "wipe" });
        }
        catch {
            // Gone already: nothing left to wipe.
        }
        try {
            old.hide(); // hidden even when the post failed
        }
        catch {
            // Gone already.
        }
        retiring.add(old);
        setTimeout(() => {
            retiring.delete(old);
            old.destroy();
        }, 0);
    }
    function mount() {
        retire();
        let r = null;
        // Only the current renderer is heard: a retired one's file is zero-filled, nothing else.
        r = env.mountRenderer((data) => {
            if (r !== null && r === renderer)
                onRendererData(data);
            else
                dropRendererData(data);
        });
        renderer = r;
        shownContent = false;
        // First: the renderer draws desktop until it knows the layout.
        renderer.post({ t: "layout", ...layout });
        renderer.post({ t: "release", version: release, channel, signer });
        if (refused)
            renderer.post({ t: "buildRefused", ...refused });
        applyTheme(true);
        refreshMic();
    }
    function toWorker(cmd) {
        worker?.post(cmd);
    }
    /**
     * Messages of the open chat `convId` given to the renderer: attachment actions, retries and
     * removals may name them, replies quote them. An update of one it does not hold is dropped
     * there; not recorded here.
     */
    function noteShown(convId, items, update) {
        const ids = chatEntry(replyIds, convId);
        for (const m of items) {
            if (update && !shownMsgs.has(m.id))
                continue;
            shownMsgs.set(m.id, new Map(m.attachments.map((x) => [x.index, { name: x.fileName, size: x.size }])));
            if (m.outgoing && m.status === "failed")
                shownFailed.add(m.id);
            else
                shownFailed.delete(m.id);
            ids.delete(m.id);
            ids.add(m.id);
            if (ids.size > TARGET_IDS)
                ids.delete(ids.values().next().value);
        }
    }
    /** `map`'s entry for `convId`, made the latest; the oldest chat beyond TARGET_CHATS is dropped. */
    function chatEntry(map, convId, fresh = false) {
        const cur = fresh ? undefined : map.get(convId);
        map.delete(convId);
        const set = cur ?? new Set();
        map.set(convId, set);
        while (map.size > TARGET_CHATS)
            map.delete(map.keys().next().value);
        return set;
    }
    /** A reply target of `convId`: absent, or a message shown in that chat. */
    function replyOk(convId, replyTo) {
        return replyTo === undefined || replyIds.get(convId)?.has(replyTo) === true;
    }
    /** Mentions of `convId`: absent, or each naming a handle of that chat's latest members answer. */
    function mentionsOk(convId, mentions) {
        if (mentions === undefined)
            return true;
        const known = handles.get(convId);
        return known !== undefined && mentions.every((m) => known.has(m.member));
    }
    /**
     * A message action (react, edit, delete, retry): only for a message shown in the open chat,
     * with mentions it was given handles for, one send token each (the core checks the rest:
     * ours, the limits, the group state). Anything refused here is answered with a fixed code,
     * so the renderer's action does not stay pending.
     */
    function forwardAction(a) {
        if (screen !== "chats")
            return;
        const refuse = (error) => {
            renderer?.post({ t: "actionFailed", action: a.t, convId: a.convId, msgId: a.msgId, error });
        };
        if (a.convId !== openConv || !shownMsgs.has(a.msgId))
            return refuse("bad target");
        if (a.t === "edit" && !mentionsOk(a.convId, a.mentions))
            return refuse("bad mention");
        if (!takeSendToken())
            return refuse("send failed");
        toWorker(a);
    }
    /** The file name of attachment `index` of a shown message (undefined: not addressable). */
    function shownAttachment(msgId, index) {
        if (screen !== "chats")
            return undefined;
        const a = shownMsgs.get(msgId)?.get(index);
        return a === undefined ? undefined : a.name;
    }
    /** A file name Desktop never saves (isFileDangerous), as the sender gave it or as it would be saved. */
    const dangerous = (raw) => isFileDangerous(raw ?? "") || isFileDangerous(saveFileName(raw));
    /** No save may start: one is in flight, its bytes wait in a dialog, or another dialog is open. */
    const saveBusy = () => pendingSaves.size > 0 || saveOffer !== null || dialog !== null;
    /** Save one shown attachment (a tile's or the viewer's Save, or the menu's Download). */
    function startSave(msgId, index) {
        const name = shownAttachment(msgId, index);
        if (name === undefined || saveBusy())
            return;
        if (dangerous(name)) {
            saveNotice(SAVE_TEXT.dangerous);
            return;
        }
        if (!takeSlot(msgId, index))
            return;
        pendingSaves.set(attKey(msgId, index), { name, seq: askOpen(msgId, index, "save") });
    }
    /**
     * Save `bytes` as a file named `name` (already sanitized) from this (top) page, in
     * the save dialog's click handler; the bytes and the URL never reach the renderer.
     */
    function saveBytes(bytes, name) {
        const blob = new Blob([bytes], { type: "application/octet-stream" });
        wipe(bytes); // the Blob holds its own copy
        const url = objectUrls.create(blob);
        saveUrls.add(url);
        try {
            const a = doc.createElement("a");
            a.setAttribute("href", url);
            a.setAttribute("download", name);
            a.setAttribute("rel", "noopener");
            a.click(); // detached: never part of the page
        }
        finally {
            setTimeout(() => { if (saveUrls.delete(url))
                objectUrls.revoke(url); }, SAVE_REVOKE_MS);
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
                    // After a terminated (or failed) worker: a fresh one (it starts pairing by itself).
                    // One that cannot be created ends as the closed view again (onWorkerFail).
                    if (worker === null || coreBroken) {
                        terminateWorker();
                        spawnCore();
                    }
                    else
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
            case "loadNewBuild":
                confirmNewBuild(); // it checks the gate itself (and again on the confirm)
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
                if (openConv !== a.id)
                    voice.chatChanged(); // its voice slot goes with it
                openConv = a.id;
                refreshAllowed = groups.has(a.id);
                membersAsked = false;
                membersWaiting = null;
                shownMsgs.clear(); // the renderer shows only this conversation's messages now
                shownFailed.clear();
                // Saves of the old chat are dropped (their late bytes are wiped), with their dialog.
                for (const k of [...pendingSaves.keys()])
                    dropSave(k);
                if (saveOffer !== null)
                    closeDialog();
                toWorker({ t: "openConversation", convId: a.id });
                return;
            case "navPush":
                if (navInUse() && takeNavToken())
                    nav?.push(a.level);
                return;
            case "navBack":
                if (navInUse() && takeNavToken())
                    nav?.back();
                return;
            case "closeConversation":
                // Phone and tablet back: nothing is open any more (its messages are no targets, the
                // notifier shows it again, the worker stops reloading it).
                if (screen !== "chats" || openConv === null)
                    return;
                openConv = null;
                voice.chatChanged();
                refreshAllowed = false;
                membersAsked = false;
                membersWaiting = null;
                shownMsgs.clear();
                shownFailed.clear();
                for (const k of [...pendingSaves.keys()])
                    dropSave(k);
                if (saveOffer !== null)
                    closeDialog();
                toWorker({ t: "closeConversation" });
                return;
            case "refreshGroup":
                if (screen !== "chats" || a.convId !== openConv || !groups.has(a.convId) || !refreshAllowed)
                    return;
                refreshAllowed = false;
                toWorker({ t: "refreshGroup", convId: a.convId });
                return;
            case "loadMore":
                if (screen === "chats" && a.convId === openConv)
                    toWorker({ t: "loadMore", convId: a.convId, before: a.before });
                return;
            case "retryGroupSend": {
                // Only a shown message of the open group while it may send ("ok"), or of the open
                // direct chat (our failed text, sent again in place); one retry per message at a time
                // (the core checks C3 and the message again).
                const mayRetry = groups.has(a.convId) ? groups.get(a.convId) === "ok" :
                    known.has(a.convId) && shownFailed.has(a.messageId);
                if (screen !== "chats" || a.convId !== openConv || !mayRetry || !shownMsgs.has(a.messageId) ||
                    retrying.has(a.messageId))
                    return;
                if (!takeSendToken()) {
                    renderer?.post({ t: "error", where: "send", code: "failed", message: "sending too fast, retry dropped" });
                    renderer?.post({ t: "retryDone", convId: a.convId, messageId: a.messageId });
                    return;
                }
                retrying.add(a.messageId);
                toWorker({ t: "retryGroupSend", convId: a.convId, messageId: a.messageId });
                return;
            }
            case "sendText": {
                if (screen !== "chats")
                    return;
                const token = a.token;
                // A token already in flight is never forwarded (or answered) twice.
                if (token !== undefined && textTokens.has(token))
                    return;
                // Not sent: with a token its own answer (the pending bubble says it), else an error
                // as before. Only for a chat the renderer was given.
                const refuse = (code, message, noToken) => {
                    if (token === undefined) {
                        if (noToken)
                            renderer?.post({ t: "error", where: "send", code, message });
                    }
                    else if (known.has(a.convId))
                        renderer?.post({ t: "textSendFailed", convId: a.convId, token, code, message });
                };
                if (a.convId !== openConv) {
                    refuse("failed", "send failed", false);
                    return;
                }
                const state = groups.get(a.convId);
                if (state !== undefined && state !== "ok") {
                    if (isSendRefusal(state))
                        refuse(state, "", false);
                    else
                        refuse("failed", "send failed", false);
                    return;
                }
                // The quote and the mentions name only what this chat showed / was given (the core
                // resolves them once more); refused as the core would refuse them.
                const bad = !replyOk(a.convId, a.replyTo) ? "bad reply target" : !mentionsOk(a.convId, a.mentions) ? "bad mention" : null;
                if (bad !== null) {
                    refuse("failed", bad, true);
                    return;
                }
                if ((token !== undefined && textTokens.size >= LIMITS.pendingTexts) || !takeSendToken()) {
                    refuse("failed", "sending too fast, message dropped", true);
                    return;
                }
                const cmd = { t: "sendText", convId: a.convId, text: a.text };
                if (a.replyTo !== undefined)
                    cmd.replyTo = a.replyTo;
                if (a.mentions !== undefined)
                    cmd.mentions = a.mentions;
                if (a.styles !== undefined)
                    cmd.styles = a.styles;
                if (token !== undefined) {
                    cmd.token = token;
                    textTokens.set(token, a.convId);
                }
                toWorker(cmd);
                return;
            }
            case "react":
            case "edit":
            case "delete":
            case "retry":
                forwardAction(a);
                return;
            case "members":
                // The open group only, once per open, one request at a time (no network: the core
                // reads its store), at most one per window across chats.
                if (screen !== "chats" || a.convId !== openConv || !groups.has(a.convId) || membersPending.has(a.convId) ||
                    membersAsked)
                    return;
                membersAsked = true;
                if (membersTimer !== null)
                    membersWaiting = a.convId;
                else
                    sendMembers(a.convId);
                return;
            case "lock":
                // The reply targets and mention handles go at once, before the worker reports the lock.
                replyIds.clear();
                handles.clear();
                if (screen === "chats" || screen === "link")
                    requestLock();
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
                pendingViews.set(key, askOpen(a.msgId, a.index, "view"));
                return;
            }
            case "keepAttachment":
            case "unkeepAttachment": {
                if (shownAttachment(a.msgId, a.index) === undefined)
                    return;
                // Counted until the worker answers (keepDone); no room: the keep fails as a network
                // error would (the renderer may try again).
                if (keepCount >= MAX_ATTACHMENTS_IN_FLIGHT) {
                    renderer?.post({ t: "attachmentError", msgId: a.msgId, index: a.index, code: "network" });
                    return;
                }
                const key = attKey(a.msgId, a.index);
                pendingKeeps.set(key, (pendingKeeps.get(key) ?? 0) + 1);
                keepCount++;
                toWorker({ t: a.t, msgId: a.msgId, index: a.index });
                return;
            }
            case "saveAttachment":
                // One save at a time: none while one is in flight or its dialog is open.
                startSave(a.msgId, a.index);
                return;
            case "setAutoKeep":
                if (screen === "chats" && known.has(a.convId))
                    toWorker({ t: "setAutoKeep", convId: a.convId, on: a.on });
                return;
            case "setTheme":
                // Applied once the worker reports the choice stored ("themeSetting").
                if (screen === "chats")
                    toWorker({ t: "setTheme", mode: a.mode });
                return;
            case "setNotifyContent":
                // Applied once the worker reports it stored ("notifyContent"). The value only.
                if (screen === "chats")
                    toWorker({ t: "setNotifyContent", content: a.content });
                return;
            case "useEmoji":
                // The worker answers with "emojiPrefs" once stored. The emoji only (a table emoji).
                if (screen === "chats")
                    toWorker({ t: "useEmoji", emoji: a.emoji });
                return;
            case "setSkinTone":
                if (screen === "chats")
                    toWorker({ t: "setSkinTone", tone: a.tone });
                return;
            case "setNotify":
                // Applied once the worker reports it stored ("notifySetting").
                if (screen !== "chats")
                    return;
                if (a.on)
                    enableNotify();
                else
                    toWorker({ t: "setNotify", on: false });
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
            case "sendAttachment":
                forwardSend(a);
                return;
            case "cancelAttachmentSend":
                // Any known conversation: the send queue survives a chat switch. Never the shell's own
                // voice upload (the renderer never started it).
                if (screen === "chats" && known.has(a.convId) && !voice.ownsUpload(a.convId))
                    toWorker({ t: a.t, convId: a.convId });
                return;
            case "pictures": {
                // Each request replaces the last; only known ids reach the worker.
                if (screen !== "chats")
                    return;
                const next = knownPictures(a.ids, a.open);
                pictureIds = new Set(next.ids); // in effect at once, for the pictures passed on
                if (picturesTimer !== null)
                    picturesPending = next;
                else
                    sendPictures(next);
                return;
            }
            case "declineCall":
                // Calls (Review Focus 2): only for a chat that rings now (the worker's list, known, on
                // the chats screen): a renderer cannot make the core send for any other chat.
                if (screen === "chats" && rings.some((r) => r.convId === a.convId))
                    toWorker({ t: "declineCall", convId: a.convId });
                return;
            case "pinChat":
            case "unpinChat":
                // Pin from signal-web: only a chat the renderer was given, on the chats screen.
                if (screen === "chats" && known.has(a.convId))
                    toWorker({ t: a.t, convId: a.convId });
                return;
            case "composing": {
                // Typing indicators: the open chat only, on the chats screen, where its composer may send
                // (a group "ok"; the core refuses unknown chats and message requests too). Desktop's draft
                // path (facts 11.2): each report restarts the debounce; see composingSettled. The core
                // owns every timer and send: this only bounds what a renderer can make the worker do.
                if (!composingOpen(a.convId))
                    return;
                composingDraft = { convId: a.convId, hasText: a.hasText };
                if (composingTimer !== null)
                    clearTimeout(composingTimer);
                composingTimer = setTimeout(composingSettled, COMPOSING_DEBOUNCE_MS);
                return;
            }
            case "voiceSlot":
                // Only shows or hides the shell's mic (refreshMic); never starts anything. Chats screen
                // and known chats only.
                if (screen === "chats")
                    voice.slot(a);
                return;
            case "removeFailedMessage":
                // Only a shown message of the open conversation (the core checks it is a failed own one).
                // A dropped one is answered as refused, so its Remove does not stay pending.
                if (screen !== "chats" || a.convId !== openConv || !shownMsgs.has(a.messageId)) {
                    renderer?.post({ t: "error", where: "remove", code: "failed", message: REMOVE_REFUSED_TEXT });
                    return;
                }
                toWorker({ t: a.t, convId: a.convId, messageId: a.messageId });
                return;
        }
    }
    /**
     * Forward a file to send to the worker, moving its buffer (no copy stays here), on the
     * chats screen and for a known conversation only (any of them: the send queue survives a
     * chat switch; the core checks C3). One send at a time across all conversations: while
     * one is in flight another is refused with "upload in progress". Anything not forwarded
     * is zero-filled; on the chats screen it is also answered ("send failed" for an unknown
     * conversation, when there is no worker or when the post throws).
     */
    function forwardSend(a) {
        const bytes = a.bytes;
        const w = worker;
        if (screen !== "chats") {
            wipeSend(bytes);
            return;
        }
        if (!known.has(a.convId)) {
            // Answered after the wipe, so the renderer's queue does not wait for ever.
            wipeSend(bytes);
            renderer?.post({ t: "attachmentSendFailed", convId: a.convId, error: "send failed", notSaved: false });
            return;
        }
        // A send that reaches no worker is answered, so the renderer's queue does not wait forever.
        const failed = () => {
            wipeSend(bytes);
            renderer?.post({ t: "attachmentSendFailed", convId: a.convId, error: "send failed", notSaved: false });
        };
        if (!w) {
            failed();
            return;
        }
        if (sendingConv !== null) {
            wipeSend(bytes);
            renderer?.post({ t: "attachmentSendFailed", convId: a.convId, error: "upload in progress", notSaved: false });
            return;
        }
        // A quote or mention only of what that chat showed / was given (also after a switch).
        const bad = !replyOk(a.convId, a.replyTo) ? "bad reply target" : !mentionsOk(a.convId, a.mentions) ? "bad mention" : null;
        if (bad !== null) {
            wipeSend(bytes);
            renderer?.post({ t: "attachmentSendFailed", convId: a.convId, error: bad, notSaved: false });
            return;
        }
        const cmd = {
            t: "sendAttachment", convId: a.convId, bytes, fileName: a.fileName, width: a.width, height: a.height,
            caption: a.caption, retryOf: a.retryOf,
        };
        if (a.replyTo !== undefined)
            cmd.replyTo = a.replyTo;
        if (a.mentions !== undefined)
            cmd.mentions = a.mentions;
        if (a.styles !== undefined)
            cmd.styles = a.styles;
        try {
            w.post(cmd, [bytes]);
        }
        catch {
            failed(); // not moved (a refused transfer): its plaintext does not stay here
            return;
        }
        sendingConv = a.convId;
    }
    /** Ask for `convId`'s members and open the window; a request waiting at its end goes then. */
    function sendMembers(convId) {
        membersPending.add(convId);
        toWorker({ t: "members", convId });
        membersTimer = setTimeout(() => {
            membersTimer = null;
            const next = membersWaiting;
            membersWaiting = null;
            if (next !== null && next === openConv && screen === "chats" && !stopped)
                sendMembers(next);
        }, PICTURES_INTERVAL_MS);
    }
    /** Whether a composing report for `convId` may go on: the open, known chat on the chats screen,
     *  whose composer may send (a group "ok"). Asked on each report and again when it goes. */
    function composingOpen(convId) {
        if (screen !== "chats" || stopped || convId !== openConv || !known.has(convId))
            return false;
        return !groups.has(convId) || groups.get(convId) === "ok";
    }
    /**
     * The draft settled (Desktop's `debounce(saveDraft, 100)`, composer.preload L1331, L1682): no
     * report for COMPOSING_DEBOUNCE_MS. A non-empty draft bumps (L1707-1722; the renderer reports only
     * a changed draft, its saveDraft check) through the
     * COMPOSING_MS throttle (`throttle(bumpTyping, 300)`, conv L555, lodash's: leading and
     * trailing); an empty one goes once after a forwarded "has text" (the core does nothing for it).
     * Only while its chat is still the open one: a draft of a chat just left is dropped.
     */
    function composingSettled() {
        composingTimer = null;
        const d = composingDraft;
        composingDraft = null;
        if (d === null || !composingOpen(d.convId))
            return;
        if (!d.hasText) {
            if (composingText.delete(d.convId))
                toWorker({ t: "composing", convId: d.convId, hasText: false });
            return;
        }
        const wait = composingAt + COMPOSING_MS - now();
        if (wait <= 0) {
            composingForward(d.convId);
            return;
        }
        // Within the window: one trailing call at its end, for the latest chat.
        composingTrailingConv = d.convId;
        if (composingTrailing !== null)
            return;
        composingTrailing = setTimeout(() => {
            composingTrailing = null;
            const c = composingTrailingConv;
            composingTrailingConv = null;
            if (c !== null && composingOpen(c))
                composingForward(c);
        }, wait);
    }
    /** Forward "has text" for `convId` now; the COMPOSING_MS window starts. */
    function composingForward(convId) {
        composingAt = now();
        composingText.add(convId);
        toWorker({ t: "composing", convId, hasText: true });
    }
    /**
     * Send a pictures request and open a window: until it closes, requests only replace
     * `picturesPending`, which is sent then (opening the next window), filtered against `known`
     * again. An empty list is sent too: the core then forgets its view set and queue (M3).
     */
    function sendPictures(req) {
        if (screen !== "chats" || stopped)
            return;
        toWorker({ t: "pictures", ids: req.ids, open: req.open });
        picturesTimer = setTimeout(() => {
            picturesTimer = null;
            const next = picturesPending;
            picturesPending = null;
            if (next)
                sendPictures(knownPictures(next.ids, next.open));
        }, PICTURES_INTERVAL_MS);
    }
    /**
     * `ids` filtered to known conversations; `open` only while its first id survived the
     * filter and is the chat the shell tracks as open (`openConv`), so neither a dropped open
     * chat nor a renderer's claim for another chat makes a row "open".
     */
    function knownPictures(ids, open) {
        const kept = ids.filter((id) => known.has(id));
        return { ids: kept, open: open && kept.length > 0 && kept[0] === ids[0] && kept[0] === openConv };
    }
    /** Data from a retired renderer: only a file it sent is touched (zero-filled). */
    function dropRendererData(data) {
        const a = parseRendererAction(data);
        if (a?.t === "sendAttachment")
            wipeSend(a.bytes);
        else {
            const refused = rejectedSendBuffer(data);
            if (refused)
                wipeSend(refused);
        }
    }
    function onRendererData(data) {
        const a = stopped ? null : parseRendererAction(data);
        if (a) {
            onAction(a);
            refreshMic();
            return;
        }
        // A refused (or late) file send: its plaintext does not stay here.
        const refused = rejectedSendBuffer(data);
        if (refused)
            wipeSend(refused);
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
        if (state === "chats" || state === "link") {
            shownContent = true;
            awaitResetAnswer(); // a new session: an earlier reset still unanswered is awaited a while
        }
        if (state !== "chats") {
            nav?.collapse(); // lock, unlink, reset: the chats screen's entries go
            closeDialog();
            forgetSession();
        }
        screen = state;
        renderer?.post({ t: "screen", screen: state });
        // Reported on the link screen: the renderer learns it once the chats screen shows.
        if (state === "chats" && notifyOn !== null)
            postNotifySetting(notifyOn);
        if (state === "chats" && notifyContentReported)
            renderer?.post({ t: "notifyContent", content: notifyContent });
        if (state === "chats" && emojiPrefs !== null)
            renderer?.post(emojiPrefs);
        if (state === "pair" && pendingNotice) {
            const notice = pendingNotice;
            pendingNotice = null;
            renderer?.post({ t: "notice", notice });
        }
    }
    /**
     * Worker events heard while no screen is shown (at boot before the first state, or while a
     * lock, unlink or reset waits for the worker): only these. Session data the worker sent
     * before it handled the lock (titles, messages, progress) never reaches a renderer before a
     * screen exists; before the first state a core-load error passes too.
     */
    const NO_SCREEN_EVENTS = new Set(["state", "lockFailed", "locking", "unlinked", "reset"]);
    /** A worker event that is not passed on: bytes it carries are zero-filled. */
    function dropWorkerEvent(e) {
        if (e.t === "attachment")
            wipeSend(e.bytes);
    }
    function onWorker(e) {
        if (screen === null && !NO_SCREEN_EVENTS.has(e.t) && !(e.t === "error" && e.where === "core" && !coreReady)) {
            dropWorkerEvent(e);
            return;
        }
        switch (e.t) {
            case "state":
                coreReady = true;
                if (e.state === "pair")
                    clearLockTimer();
                // The worker confirmed the locked state with the reset unanswered: its outcome is
                // awaited a while, else the user is told it may have failed.
                if (e.state === "pair")
                    awaitResetAnswer();
                showState(e.state);
                return;
            case "lockFailed":
                // The core could not lock: its keys may remain in the worker.
                forceLock();
                return;
            case "locking":
                // The worker drops its client (any path, its own too): nothing of the account stays
                // shown, and a lock() that hangs is terminated after the grace.
                clearForLock();
                return;
            case "themeSetting":
                // Only an unlocked session has a stored setting.
                if (screen !== "chats" && screen !== "link")
                    return;
                theme = e.setting;
                applyTheme();
                return;
            case "notifySetting":
                // Only an unlocked session has a stored setting; the renderer sees it on chats only.
                if (screen !== "chats" && screen !== "link")
                    return;
                notifyOn = e.on;
                notifier.setEnabled(e.on);
                if (screen === "chats")
                    postNotifySetting(e.on);
                return;
            case "notifyContent":
                // As notifySetting: only an unlocked session has one; the renderer sees it on chats.
                if (screen !== "chats" && screen !== "link")
                    return;
                notifyContent = e.content;
                notifyContentReported = true;
                notifier.restrict(e.content); // pending and shown notifications follow it at once
                if (screen === "chats")
                    renderer?.post({ t: "notifyContent", content: e.content });
                return;
            case "emojiPrefs":
                // As notifyContent: only an unlocked session has them; the renderer sees them on chats.
                if (screen !== "chats" && screen !== "link")
                    return;
                emojiPrefs = { t: "emojiPrefs", skinTone: e.skinTone, recents: [...e.recents] };
                if (screen === "chats")
                    renderer?.post(emojiPrefs);
                return;
            case "unlinked":
                shownContent = true; // force a fresh renderer for the next screen
                pendingNotice = "unlinked";
                forgetSession();
                clearForLock(); // the worker locks next
                return;
            case "reset": {
                const notice = e.ok ? "reset" : "resetFailed";
                if (e.late === true) {
                    // The outcome of a reset whose session already ended: only if it is still awaited,
                    // and it ends nothing (the session now may be a new one).
                    if (!resetInFlight)
                        return;
                    endResetWait();
                    resetInFlight = false;
                    tellNotice(notice);
                    return;
                }
                endResetWait();
                resetInFlight = false;
                forgetSession();
                // The vault session may already have closed (pair screen shown): tell it now.
                if (screen === "pair")
                    renderer?.post({ t: "notice", notice });
                else {
                    shownContent = true;
                    pendingNotice = notice;
                    clearForLock(); // the worker locks next
                }
                return;
            }
            case "messageRemoved":
                notifier.forget(e.messageId); // its notification is taken back
                if (e.convId === openConv) {
                    shownMsgs.delete(e.messageId);
                    shownFailed.delete(e.messageId);
                }
                replyIds.get(e.convId)?.delete(e.messageId);
                renderer?.post(e);
                return;
            case "conversationRemoved":
                // Deleted on the phone (facts 7.3): its notification is taken back, and
                // nothing of its messages may be named any more. Still known: it may stay open.
                notifier.forgetChat(e.convId);
                if (e.convId === openConv) {
                    shownMsgs.clear();
                    shownFailed.clear();
                }
                replyIds.delete(e.convId);
                // Ids the renderer was given only (the worker sends no others either).
                if (known.has(e.convId))
                    renderer?.post(e);
                return;
            case "typing":
                // Typing indicators: for a known chat on the chats screen only; never notifies.
                if (screen === "chats" && known.has(e.convId))
                    renderer?.post(e);
                return;
            case "ringing":
                ringsAll = e.calls;
                applyRings();
                return;
            case "declineFailed":
            case "actionDone":
            case "actionFailed":
            case "pinFailed":
            case "pinDone":
                // Ids the renderer was given and fixed codes only (a pin's also its direction); for any
                // known chat (open or not). A Decline's failure too, whether or not the chat still rings:
                // the core ends the ring before it sends, so a send failure comes after the list without it.
                if (screen === "chats" && known.has(e.convId))
                    renderer?.post(e);
                return;
            case "members": {
                // Only an asked-for answer; its handles become that chat's mention targets. A failed
                // one changes none of them (the last good answer's handles stay valid).
                if (!membersPending.delete(e.convId))
                    return;
                if ("items" in e) {
                    const set = chatEntry(handles, e.convId, true);
                    for (const m of e.items)
                        set.add(m.handle);
                }
                if (screen === "chats" && e.convId === openConv)
                    renderer?.post(e);
                return;
            }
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
                    if (c.kind === "group") {
                        const state = c.sendState ?? "loading";
                        // Newly unavailable: the open group may be refreshed once more (its Retry).
                        if (state === "unavailable" && groups.get(c.id) !== "unavailable" && c.id === openConv)
                            refreshAllowed = true;
                        groups.set(c.id, state);
                    }
                    else
                        groups.delete(c.id);
                }
                renderer?.post(e);
                applyRings(); // a ring that came before its chat was known shows now
                return;
            case "retryDone":
                retrying.delete(e.messageId);
                renderer?.post(e);
                return;
            case "textSendDone":
            case "textSendFailed": {
                // Only the answer for a token this renderer's send carried, for its chat, once.
                if (textTokens.get(e.token) !== e.convId)
                    return;
                textTokens.delete(e.token);
                if (screen !== "chats")
                    return;
                // Its stored message is shown as a "messages" one is (a reply, retry or remove may name it).
                const m = e.t === "textSendDone" ? e.message : e.record;
                if (e.convId !== openConv) {
                    // Not the open chat: the bubble's answer only, nothing of the stored message (the
                    // chat loads it from the core when it is opened again).
                    if (e.t === "textSendDone")
                        renderer?.post({ t: "textSendDone", convId: e.convId, token: e.token });
                    else
                        renderer?.post({ t: "textSendFailed", convId: e.convId, token: e.token, code: e.code, message: e.message });
                    return;
                }
                if (m)
                    noteShown(e.convId, [m], false);
                renderer?.post(e);
                return;
            }
            case "attachmentSendDone":
            case "attachmentSendFailed":
                // The send in flight ended (only an answer naming its own conversation ends it).
                if (e.convId === sendingConv)
                    sendingConv = null;
                // The shell's own voice note: the renderer's queue never asked (R12); its message
                // comes with the normal message events (a refusal before that shows in the strip).
                if (voice.workerEvent(e))
                    return;
                if (screen === "chats" && known.has(e.convId))
                    renderer?.post(e);
                return;
            case "attachmentSendStarted":
            case "attachmentProgress":
                if (voice.workerEvent(e))
                    return; // the shell's voice note (R12)
                // Ids, numbers and fixed codes only; on the chats screen, for any known
                // conversation (open or not).
                if (screen === "chats" && known.has(e.convId))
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
            case "messages": {
                if (e.convId === openConv)
                    noteShown(e.convId, e.items, e.update === true);
                // Deleted for everyone: its notification is taken back (Desktop's removeBy).
                for (const m of e.items)
                    if (m.deleted === true)
                        notifier.forget(m.id);
                renderer?.post(e);
                return;
            }
            case "incoming":
                // Not checked against `known`: the core emits messageAdded before the conversation
                // update, and at unlock it connects before the list loads. The click checks `known`;
                // the id never leaves the shell. Only on the chats screen and never while the
                // history import writes (it posts no message events; this is a second guard).
                if (notifyOn === true && screen === "chats") {
                    // Revoked during the session: fail closed.
                    const p = notifyEnv.permission();
                    if (p !== "granted") {
                        failClosed(p);
                        return;
                    }
                }
                notifier.restrict(notifyContent); // the session's setting, also after a remount cleared it
                notifier.onIncoming(e.convId, openConv, screen !== "chats" || historyPhase === "importing", e.msgId ?? null, allowedShellText(e.title, e.body));
                return;
            case "keepDone": {
                const key = attKey(e.msgId, e.index);
                const n = pendingKeeps.get(key);
                if (n === undefined)
                    return; // not asked for (or forgotten by a lock)
                if (n > 1)
                    pendingKeeps.set(key, n - 1);
                else
                    pendingKeeps.delete(key);
                keepCount--;
                return;
            }
            case "attachment": {
                const { purpose, seq, ...u } = e;
                const key = attKey(e.msgId, e.index);
                if (purpose === "save") {
                    const p = pendingSaves.get(key);
                    // Not this key's current request: a dropped one's answer frees its slot (wiped).
                    if (p === undefined || p.seq !== seq) {
                        droppedSaves.delete(seq);
                        wipe(e.bytes);
                        return;
                    }
                    const name = p.name;
                    pendingSaves.delete(key);
                    confirmSave(e.bytes, name);
                    return;
                }
                // Not asked for (or not this request): wiped.
                if (pendingViews.get(key) !== seq) {
                    wipe(e.bytes);
                    return;
                }
                pendingViews.delete(key);
                // Display: only for a message of the conversation the renderer shows (it
                // cannot make a URL for a closed view); anything else is wiped and dropped.
                if (shownAttachment(e.msgId, e.index) === undefined) {
                    wipe(e.bytes);
                    return;
                }
                renderer?.post(u, [u.bytes]);
                return;
            }
            case "attachmentError": {
                const key = attKey(e.msgId, e.index);
                // Only an open's error (tagged with its purpose) answers an open; a keep's error for
                // the same attachment frees no slot.
                if ("purpose" in e) {
                    if (e.purpose === "view") {
                        if (pendingViews.get(key) === e.seq)
                            pendingViews.delete(key);
                    }
                    else if (pendingSaves.get(key)?.seq === e.seq) {
                        // Answered: this key's current request.
                        pendingSaves.delete(key);
                    }
                    else
                        droppedSaves.delete(e.seq); // a dropped request's answer (the new one runs on)
                }
                if (shownAttachment(e.msgId, e.index) !== undefined) {
                    renderer?.post({ t: "attachmentError", msgId: e.msgId, index: e.index, code: e.code });
                }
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
    /**
     * A picture for the renderer: only for an id of its latest request, on the chats screen,
     * moved on (transferred). Anything else (unasked, off the chats screen, no renderer, a
     * failed post) is zero-filled and dropped.
     */
    function forwardPicture(e) {
        const r = renderer;
        if (screen === "chats" && !stopped && r && pictureIds.has(e.convId)) {
            try {
                if (e.bytes)
                    r.post(e, [e.bytes]);
                else
                    r.post(e);
                return;
            }
            catch {
                // Not moved: wiped below.
            }
        }
        if (e.bytes)
            wipeSend(e.bytes);
    }
    /**
     * The worker's error or messageerror event, or it could not be created. Before a screen the
     * core did not load; after one, the renderer shows a fixed failure ("coreFailed") on any
     * screen. Nothing is wiped here, and the worker is terminated only when a lock waits for it
     * (forceLock), on the pair screen (pairBroken), or when a voice note the core has not stored
     * waits for it; then what the shell still waited for is answered as failed
     * (answerTerminated), and closing the strip's error shows the locked view. Otherwise the
     * session's own events decide.
     */
    function onWorkerFail() {
        if (stopped)
            return;
        coreBroken = true;
        // A voice note waiting for this worker's answer gets none now. The worker may still run (an
        // error event is not its end): it is terminated, so it never stores the note behind the
        // strip's error. The broken-worker path holds: a lock shows the locked view at once
        // (forceLock), and the next unlock starts a fresh worker.
        const voiceWaiting = voice.workerFailed();
        // A lock is waiting for this worker: it will not come now.
        if (lockTimer !== null) {
            forceLock();
            return;
        }
        if (screen === "pair") {
            pairBroken();
            return;
        }
        if (voiceWaiting) {
            terminateWorker();
            answerTerminated();
            // The strip shows the error and stays modal; closing it shows the locked view.
            if (dialog === null) {
                forceLock();
                return; // the locked view, not a core failure on a session that is gone
            }
            lockOnDialogClose = true;
        }
        renderer?.post(screen === null ? WORKER_LOAD_FAILED : { t: "coreFailed" });
    }
    /**
     * The worker was terminated with the session still shown: nothing it was asked will be
     * answered, so the shell answers it as the worker does with no session, through its own event
     * path (the in-flight budget is freed, no tile stays Loading): views and saves fail with
     * "network", keeps with "network" and their keepDone, the send in flight with "locked".
     */
    function answerTerminated() {
        const ref = (key) => {
            const [msgId, index] = JSON.parse(key);
            return { msgId, index };
        };
        for (const [key, seq] of [...pendingViews]) {
            onWorker({ t: "attachmentError", ...ref(key), code: "network", purpose: "view", seq });
        }
        for (const [key, p] of [...pendingSaves]) {
            onWorker({ t: "attachmentError", ...ref(key), code: "network", purpose: "save", seq: p.seq });
        }
        droppedSaves.clear(); // their answers would only free their slots
        for (const [key, n] of [...pendingKeeps]) {
            onWorker({ t: "attachmentError", ...ref(key), code: "network" });
            for (let i = 0; i < n; i++)
                onWorker({ t: "keepDone", ...ref(key) });
        }
        if (sendingConv !== null) {
            onWorker({ t: "attachmentSendFailed", convId: sendingConv, error: "locked", notSaved: false });
        }
        refreshMic();
    }
    /**
     * The worker failed (or never started) on the pair screen: no session is shown, so it is
     * terminated (a trapped instance is never asked to pair again) and the closed view offers
     * "Connect again", which starts a fresh worker.
     */
    function pairBroken() {
        terminateWorker();
        comparing = false;
        pairClosed = true;
        renderer?.post({ t: "pairState", state: "closed", reason: "failed" });
        renderer?.post({ t: "coreFailed" });
    }
    // ---- the core worker's life ------------------------------------------------------
    /** The current worker raised an error (or never loaded): a lock terminates it at once. */
    let coreBroken = false;
    /** The current worker has reported a state. */
    let coreReady = false;
    /** The current worker's number: a terminated one's late events and errors are dropped. */
    let workerGen = 0;
    /** A user lock waits for the worker's locked state until this fires (forceLock). */
    let lockTimer = null;
    /** Never keeps a test process alive (browsers return a number). */
    const unref = (t) => { t.unref?.(); };
    /**
     * Start a core worker: at boot, and on the next unlock after one was terminated. Only the
     * current worker is heard (a terminated one's late events are dropped). If it cannot be
     * created, or reports no state within CORE_START_TIMEOUT_MS, the renderer is told the
     * core did not load (a state that still comes recovers).
     */
    function spawnCore() {
        coreBroken = false;
        coreReady = false;
        const gen = ++workerGen;
        try {
            worker = env.spawnWorker((data) => { if (gen === workerGen)
                onWorkerData(data); }, () => { if (gen === workerGen)
                onWorkerFail(); });
        }
        catch {
            // Not even created (blocked script, CSP, Trusted Types): say so instead of "Loading...".
            worker = null;
            onWorkerFail();
            return;
        }
        const started = setTimeout(() => {
            if (stopped || gen !== workerGen || coreReady)
                return;
            coreBroken = true;
            // A retry's worker (the pair screen shows): replaced on the next retry.
            if (screen === "pair") {
                pairBroken();
                return;
            }
            renderer?.post(screen === null ? WORKER_LOAD_FAILED : { t: "coreFailed" });
        }, env.coreStartTimeoutMs ?? CORE_START_TIMEOUT_MS);
        unref(started);
    }
    /**
     * The user's lock. The worker reports the pair screen once its core has locked (the keys
     * are gone); a worker that does not within LOCK_GRACE_MS, one that already failed, or one
     * that reports lockFailed is terminated instead (forceLock).
     */
    function requestLock() {
        // A broken worker (also one terminated when it failed under a voice send): no grace.
        if (coreBroken) {
            forceLock();
            return;
        }
        if (!worker)
            return;
        worker.post({ t: "lock" });
        nav?.collapse();
        clearForLock();
    }
    /**
     * Give the renderer and the notifier the known chats of the worker's latest ringing list (on
     * the chats screen only), when it changed (a chat's next ring
     * is a change: its `seq` is new): the renderer draws the bar and markers, the
     * notifier raises the call notification for a new one (R11).
     */
    function applyRings() {
        if (screen !== "chats")
            return;
        const next = ringsAll.filter((r) => known.has(r.convId));
        if (JSON.stringify(next) === JSON.stringify(rings))
            return;
        rings = next;
        renderer?.post({ t: "ringing", calls: next });
        notifier.setCalls(next.map((r) => r.convId));
    }
    /**
     * The worker is locking (a user lock, unlink, reset): nothing of the account stays on screen
     * meanwhile. The renderer that showed it is wiped and replaced at once by a fresh one, which
     * shows its neutral "Loading..." (no screen) until the worker confirms the lock with the pair
     * screen, or forceLock terminates it: "locked" is never shown while the keys may remain.
     */
    function clearForLock() {
        if (screen !== "chats" && screen !== "link")
            return;
        armLockTimer();
        nav?.collapse();
        closeDialog();
        forgetSession();
        theme = "dark"; // the account's setting goes with it
        screen = null;
        mount(); // retires (wipes) the old renderer
    }
    /** The worker is locking (a user lock, unlink, reset): it must report the pair screen in time. */
    function armLockTimer() {
        if (lockTimer !== null || !worker || (screen !== "chats" && screen !== "link"))
            return;
        lockTimer = setTimeout(forceLock, env.lockGraceMs ?? LOCK_GRACE_MS);
        unref(lockTimer);
    }
    function clearLockTimer() {
        if (lockTimer !== null)
            clearTimeout(lockTimer);
        lockTimer = null;
    }
    /**
     * Terminate the worker (its memory, keys included, goes with it, and its vault session ends
     * with its connection) and show the locked pair view as if it had reported it: the
     * renderer that showed content is wiped and replaced. The next unlock starts a fresh worker.
     */
    function forceLock() {
        clearLockTimer();
        lockOnDialogClose = false;
        if (stopped)
            return;
        terminateWorker();
        showState("pair");
        pairClosed = true;
        renderer?.post({ t: "pairState", state: "closed", reason: "locked" });
    }
    /**
     * Terminate the current worker (if any); its late events and errors are dropped. A reset it
     * had not answered may have stopped half-way: the next pair view says resetFailed.
     */
    function terminateWorker() {
        const w = worker;
        worker = null;
        workerGen++;
        try {
            w?.terminate();
        }
        catch {
            // Gone already.
        }
        if (resetInFlight) {
            endResetWait();
            resetInFlight = false;
            tellNotice("resetFailed");
        }
    }
    /** `notice` on the pair screen now, else on the next one. */
    function tellNotice(notice) {
        if (screen === "pair")
            renderer?.post({ t: "notice", notice });
        else
            pendingNotice = notice;
    }
    /** A reset still unanswered: wait LOCK_GRACE_MS for its answer, then say resetFailed (once). */
    function awaitResetAnswer() {
        if (!resetInFlight || resetWait !== null)
            return;
        resetWait = setTimeout(() => {
            resetWait = null;
            if (!resetInFlight || stopped)
                return;
            resetInFlight = false;
            tellNotice("resetFailed");
        }, env.lockGraceMs ?? LOCK_GRACE_MS);
    }
    function endResetWait() {
        if (resetWait !== null)
            clearTimeout(resetWait);
        resetWait = null;
    }
    function onWorkerData(data) {
        const e = parseWorkerEvent(data);
        if (!e) {
            // Dropped: any bytes it carries are zero-filled all the same.
            const b = typeof data === "object" && data !== null ? Object.getOwnPropertyDescriptor(data, "bytes")?.value : undefined;
            if (b instanceof ArrayBuffer)
                wipe(b);
            return;
        }
        if (e.t === "picture") {
            forwardPicture(e);
            return;
        }
        if (stopped) {
            if (e.t === "state" && e.state !== "chats" && e.state !== "link")
                terminateOnLocked?.();
            return;
        }
        onWorker(e);
        refreshMic(); // the screen, the open chat or the send in flight may have changed
    }
    // ---- boot --------------------------------------------------------------------
    // Until the renderer is mounted (it then says "Loading..." until the core is ready).
    doc.body.replaceChildren(loadingIndicator(doc, LOADING_TEXT, "shell-card"));
    let haveLock;
    try {
        haveLock = await env.acquireLock(() => {
            lockLost = true; // heard even when already stopped (a Load new build ending the session)
            void stop("otherTab");
        });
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
    spawnCore();
    return handle;
}
