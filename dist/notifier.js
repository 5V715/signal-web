// SPDX-License-Identifier: AGPL-3.0-only
// Notifications for new incoming messages (shell only; the renderer never touches the
// Notification API). By default every notification is the same fixed text: no name, text,
// id or count reaches the operating system. With the notification content setting (facts
// 6.13) the shell hands over a title and body the core built from the vault; nothing else
// (no id, icon, image, data or actions) ever goes to the OS. The chat and message to act on
// are kept here, in memory only, and dropped with any pending text by clear(). The browser
// API is injected (NotifyEnv) so this is testable; browserNotifyEnv is the real one.
/** The fixed notification (the default setting: nothing of a message). */
export const NOTIFY_TITLE = "Signal";
export const NOTIFY_BODY = "New Message";
/** One tag: each notification replaces the previous one in the OS, they never pile up. */
export const NOTIFY_TAG = "signal-web";
/** At most one notification per this window; later messages replace it once it ends. */
export const NOTIFY_WINDOW_MS = 5000;
/** The fixed text (No name or content). */
export const FIXED_TEXT = Object.freeze({ title: NOTIFY_TITLE, body: NOTIFY_BODY });
/**
 * What `content` allows of `text` (null: the fixed text): nothing for "count", the title with
 * the fixed body for "name", both for "message". Applying it twice gives the stricter one.
 */
export function allowedText(content, text) {
    if (text === null || content === "count")
        return null;
    return content === "name" ? { title: text.title, body: NOTIFY_BODY } : text;
}
function sameText(a, b) {
    return a === b || (a !== null && b !== null && a.title === b.title && a.body === b.body);
}
/** No Notification API: nothing is ever shown. */
export const UNSUPPORTED_NOTIFY_ENV = {
    permission: () => "unsupported",
    request: () => Promise.reject(new Error("notifications are not supported")),
    show: () => null,
    hidden: () => false,
    focus() { },
    now: () => Date.now(),
    setTimer: (fn, ms) => setTimeout(fn, ms),
    clearTimer: (t) => clearTimeout(t),
};
/** The browser's NotifyEnv: `Notification`, `document.visibilityState`, `window.focus()`, timers. */
export function browserNotifyEnv(g) {
    const N = typeof g.Notification === "function" ? g.Notification : null;
    return {
        permission: () => {
            if (!N)
                return "unsupported";
            const p = N.permission;
            return p === "granted" || p === "denied" ? p : "default";
        },
        // Both forms at once: the callback (old Safari) and the returned promise; the first answer
        // wins. It may throw or reject without a gesture; it may also never answer (the shell
        // times it out).
        request: () => new Promise((resolve, reject) => {
            if (!N) {
                reject(new Error("notifications are not supported"));
                return;
            }
            let done = false;
            const take = (r) => {
                if (done)
                    return;
                done = true;
                resolve(r === "granted" || r === "denied" ? r : "default");
            };
            const refuse = (e) => {
                if (done)
                    return;
                done = true;
                reject(e);
            };
            let p;
            try {
                p = N.requestPermission((r) => take(r));
            }
            catch (e) {
                refuse(e);
                return;
            }
            if (p && typeof p.then === "function")
                p.then(take, refuse);
        }),
        show: (text, onClick) => {
            if (!N)
                return null;
            let n;
            try {
                // Title and body only; no data, icon, image, badge, actions or timestamp.
                n = new N(text.title, { body: text.body, tag: NOTIFY_TAG, silent: false });
            }
            catch {
                return null; // e.g. a browser that only allows them from a service worker (Android)
            }
            n.onclick = () => { onClick(); };
            return { close: () => { try {
                    n.close();
                }
                catch { /* gone already */ } } };
        },
        hidden: () => g.doc.visibilityState !== "visible",
        focus: () => { try {
            g.win.focus();
        }
        catch { /* nothing to focus */ } },
        now: () => Date.now(),
        setTimer: (fn, ms) => setTimeout(fn, ms),
        clearTimer: (t) => clearTimeout(t),
    };
}
export class Notifier {
    env;
    onClicked;
    onFailed;
    openConv;
    enabled = false;
    shown = null;
    timer = null;
    pending = false;
    chat = null;
    /** The latest notified message (shown or pending) and its text (null: the fixed text). */
    latest = { msgId: null, text: null };
    /** The message the shown notification stands for, and its text (null: the fixed text). */
    shownMsg = null;
    shownText = null;
    /** The chat of the shown notification (meaningful only while one is shown). */
    shownChat = null;
    /** What notifications show in this session ("count" until restrict() says more). */
    content = "count";
    /** Bumped by clear(): a click on a notification of an earlier session does nothing. */
    gen = 0;
    /** A failed show was reported in this session (reported once). */
    failReported = false;
    /**
     * `onClicked`: a current notification was clicked (read the chat with clickedChat()).
     * `onFailed`: a notification could not be shown (once per session).
     * `openConv`: the chat open now (checked again when a window ends with one pending).
     */
    constructor(env, onClicked = () => { }, onFailed = () => { }, openConv = () => null) {
        this.env = env;
        this.onClicked = onClicked;
        this.onFailed = onFailed;
        this.openConv = openConv;
    }
    /** The stored setting (reported after unlock and after each change). Off closes and forgets. */
    setEnabled(on) {
        if (!on) {
            // The content setting is the session's: it stays (only clear() at a session's end drops it).
            const content = this.content;
            this.clear();
            this.content = content;
            return;
        }
        this.enabled = true;
    }
    /**
     * A new incoming message was stored in `convId` (the worker's "incoming"). Notifies only
     * while on, outside a history import, if the tab is hidden or `convId` is not the open
     * chat, and the browser permission is granted. At most one per NOTIFY_WINDOW_MS.
     */
    onIncoming(convId, openConv, historyActive, msgId = null, text = null) {
        if (!this.enabled || historyActive)
            return;
        if (!this.env.hidden() && convId === openConv)
            return;
        if (this.env.permission() !== "granted")
            return;
        this.chat = convId;
        // Stored as the setting allows now, and checked again when shown.
        this.latest = { msgId, text: allowedText(this.content, text) };
        if (this.timer !== null) {
            this.pending = true;
            return;
        }
        this.fire();
    }
    /**
     * What notifications show (the shell's reported setting). Applied when a notification is
     * shown, and at once to the pending text; a shown one with more than `content` allows is
     * closed (it is not replaced: nothing new arrived).
     */
    restrict(content) {
        this.content = content;
        this.latest = { msgId: this.latest.msgId, text: allowedText(content, this.latest.text) };
        if (this.shown !== null && !sameText(this.shownText, allowedText(content, this.shownText))) {
            this.shown.close();
            this.shown = null;
            this.shownMsg = null;
            this.shownText = null;
            if (!this.pending)
                this.chat = null;
        }
    }
    /** The chat of the latest notified message (null: none, or forgotten). */
    clickedChat() {
        return this.chat;
    }
    /**
     * Message `msgId` was deleted or removed: its notification is taken back (Desktop's
     * `removeBy` on a delete for everyone). A shown one closes; a pending one is dropped.
     */
    forget(msgId) {
        if (this.latest.msgId === msgId) {
            this.latest = { msgId: null, text: null };
            this.pending = false;
        }
        if (this.shownMsg === msgId) {
            this.shown?.close();
            this.shown = null;
            this.shownMsg = null; // a click on the closed one does nothing (not the shown one)
            this.shownText = null;
        }
        if (this.shown === null && !this.pending)
            this.chat = null;
    }
    /**
     * Chat `convId` left the list (deleted on the phone): its pending notification is dropped
     * and a shown one closes, as forget() does for one message.
     */
    forgetChat(convId) {
        if (this.chat === convId && this.pending) {
            this.latest = { msgId: null, text: null };
            this.pending = false;
        }
        if (this.shown !== null && this.shownChat === convId) {
            this.shown.close();
            this.shown = null;
            this.shownMsg = null; // a click on the closed one does nothing (not the shown one)
            this.shownText = null;
        }
        if (this.shown === null && !this.pending)
            this.chat = null;
    }
    /** Close any shown notification, forget the chat and text, cancel the window and stop until re-enabled. */
    clear() {
        this.gen++;
        this.enabled = false;
        this.shown?.close();
        this.shown = null;
        this.shownMsg = null;
        this.shownText = null;
        this.content = "count";
        this.latest = { msgId: null, text: null };
        this.chat = null;
        this.pending = false;
        this.failReported = false;
        if (this.timer !== null)
            this.env.clearTimer(this.timer);
        this.timer = null;
    }
    fire() {
        this.shown?.close();
        const gen = this.gen;
        let mine = null;
        const text = allowedText(this.content, this.latest.text);
        mine = this.env.show(text ?? FIXED_TEXT, () => this.clicked(gen, mine));
        this.shown = mine;
        this.shownMsg = mine === null ? null : this.latest.msgId;
        this.shownText = mine === null ? null : text;
        this.shownChat = mine === null ? null : this.chat;
        if (mine === null && !this.failReported) {
            this.failReported = true;
            this.onFailed();
            if (gen !== this.gen)
                return; // the handler turned notifications off
        }
        // The window runs even after a failure: at most one attempt per window.
        this.timer = this.env.setTimer(() => {
            this.timer = null;
            if (!this.pending || gen !== this.gen || this.env.permission() !== "granted")
                return;
            this.pending = false;
            // The user may have come back to that very chat meanwhile: then nothing to show.
            if (!this.env.hidden() && this.chat === this.openConv())
                return;
            this.fire();
        }, NOTIFY_WINDOW_MS);
    }
    clicked(gen, n) {
        // Stale: an earlier session's notification, or one closed since (replaced, taken back).
        if (gen !== this.gen || !this.enabled || n === null || n !== this.shown)
            return;
        this.env.focus();
        n?.close();
        this.shown?.close();
        this.shown = null;
        this.shownMsg = null;
        this.shownText = null;
        this.latest = { msgId: null, text: null };
        this.pending = false; // the user is looking now: no trailing replacement
        if (this.chat === null)
            return;
        this.onClicked();
        this.chat = null;
    }
}
