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
/**
 * Calls (facts 12.8): the one fixed call notification, at every content level (never a name,
 * number or call type), under its own tag so it neither replaces nor is replaced by a message
 * notification. Silent: signal-web plays no ringtone or call sound.
 */
export const CALL_TAG = "signal-web-call";
/** At most one notification per this window; later messages replace it once it ends. */
export const NOTIFY_WINDOW_MS = 5000;

export type NotifyPermission = "default" | "granted" | "denied" | "unsupported";

/** What one notification shows. */
export interface NotifyText { readonly title: string; readonly body: string }

/** The fixed text (No name or content). */
export const FIXED_TEXT: NotifyText = Object.freeze({ title: NOTIFY_TITLE, body: NOTIFY_BODY });

/** The call notification's fixed text (Desktop's title without a name; signal-web's body). */
export const CALL_TEXT: NotifyText = Object.freeze({ title: NOTIFY_TITLE, body: "Incoming call" });

/** What notifications show (protocol `NotifyContent`, facts 6.13). */
export type NotifyLevel = "count" | "name" | "message";

/**
 * What `content` allows of `text` (null: the fixed text): nothing for "count", the title with
 * the fixed body for "name", both for "message". Applying it twice gives the stricter one.
 */
export function allowedText(content: NotifyLevel, text: NotifyText | null): NotifyText | null {
  if (text === null || content === "count") return null;
  return content === "name" ? { title: text.title, body: NOTIFY_BODY } : text;
}

function sameText(a: NotifyText | null, b: NotifyText | null): boolean {
  return a === b || (a !== null && b !== null && a.title === b.title && a.body === b.body);
}

export interface NotifyEnv {
  permission(): NotifyPermission;
  /** Ask the browser; rejects if it refuses (e.g. no user activation) or there is no API. */
  request(): Promise<"default" | "granted" | "denied">;
  /**
   * Show `text` (title and body only); `onClick` runs on its click. null: it could not be shown.
   * `call`: the call notification (CALL_TAG, silent) instead of a message's (NOTIFY_TAG).
   */
  show(text: NotifyText, onClick: () => void, call?: boolean): { close(): void } | null;
  /** The tab is not visible. */
  hidden(): boolean;
  focus(): void;
  now(): number;
  setTimer(fn: () => void, ms: number): unknown;
  clearTimer(t: unknown): void;
}

/** No Notification API: nothing is ever shown. */
export const UNSUPPORTED_NOTIFY_ENV: NotifyEnv = {
  permission: () => "unsupported",
  request: () => Promise.reject(new Error("notifications are not supported")),
  show: () => null,
  hidden: () => false,
  focus() {},
  now: () => Date.now(),
  setTimer: (fn, ms) => setTimeout(fn, ms),
  clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
};

interface NotificationLike { onclick: ((this: unknown, ev: unknown) => unknown) | null; close(): void }
interface NotificationCtor {
  readonly permission: string;
  /** The old Safari form answers through the callback only and returns undefined. */
  requestPermission(cb?: (r: string) => void): Promise<string> | undefined;
  new (title: string, options: { body: string; tag: string; silent: boolean }): NotificationLike;
}

/** The browser's NotifyEnv: `Notification`, `document.visibilityState`, `window.focus()`, timers. */
export function browserNotifyEnv(g: {
  Notification: unknown;
  doc: { readonly visibilityState: string };
  win: { focus(): void };
}): NotifyEnv {
  const N = typeof g.Notification === "function" ? g.Notification as NotificationCtor : null;
  return {
    permission: () => {
      if (!N) return "unsupported";
      const p = N.permission;
      return p === "granted" || p === "denied" ? p : "default";
    },
    // Both forms at once: the callback (old Safari) and the returned promise; the first answer
    // wins. It may throw or reject without a gesture; it may also never answer (the shell
    // times it out).
    request: () => new Promise<"default" | "granted" | "denied">((resolve, reject) => {
      if (!N) {
        reject(new Error("notifications are not supported"));
        return;
      }
      let done = false;
      const take = (r: unknown): void => {
        if (done) return;
        done = true;
        resolve(r === "granted" || r === "denied" ? r : "default");
      };
      const refuse = (e: unknown): void => {
        if (done) return;
        done = true;
        reject(e);
      };
      let p: unknown;
      try {
        p = N.requestPermission((r) => take(r));
      } catch (e) {
        refuse(e);
        return;
      }
      if (p && typeof (p as Promise<string>).then === "function") (p as Promise<string>).then(take, refuse);
    }),
    show: (text, onClick, call = false) => {
      if (!N) return null;
      let n: NotificationLike;
      try {
        // Title and body only; no data, icon, image, badge, actions or timestamp. A call's is
        // silent (Desktop's `notifyForCall` passes `silent: true`; no ringtone here).
        n = new N(text.title, { body: text.body, tag: call ? CALL_TAG : NOTIFY_TAG, silent: call });
      } catch {
        return null; // e.g. a browser that only allows them from a service worker (Android)
      }
      n.onclick = () => { onClick(); };
      return { close: () => { try { n.close(); } catch { /* gone already */ } } };
    },
    hidden: () => g.doc.visibilityState !== "visible",
    focus: () => { try { g.win.focus(); } catch { /* nothing to focus */ } },
    now: () => Date.now(),
    setTimer: (fn, ms) => setTimeout(fn, ms),
    clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
  };
}

export class Notifier {
  private enabled = false;
  private shown: { close(): void } | null = null;
  private timer: unknown = null;
  private pending = false;
  private chat: string | null = null;
  /** The latest notified message (shown or pending) and its text (null: the fixed text). */
  private latest: { msgId: string | null; text: NotifyText | null } = { msgId: null, text: null };
  /** The message the shown notification stands for, and its text (null: the fixed text). */
  private shownMsg: string | null = null;
  private shownText: NotifyText | null = null;
  /** The chat of the shown notification (meaningful only while one is shown). */
  private shownChat: string | null = null;
  /** What notifications show in this session ("count" until restrict() says more). */
  private content: NotifyLevel = "count";
  /** Bumped by clear(): a click on a notification of an earlier session does nothing. */
  private gen = 0;
  /** A failed show was reported in this session (reported once). */
  private failReported = false;
  /** The chats of the last setCalls list (a ring new since then raises the call notification). */
  private calls: ReadonlySet<string> = new Set();
  /** The shown call notification, and the chat its click opens (the newest ringing one). */
  private callShown: { close(): void } | null = null;
  private callChat: string | null = null;
  /** While a call notification's click is handled: the chat clickedChat() reports. */
  private clicking: string | null = null;

  /**
   * `onClicked`: a current notification was clicked (read the chat with clickedChat()).
   * `onFailed`: a notification could not be shown (once per session).
   * `openConv`: the chat open now (checked again when a window ends with one pending).
   */
  constructor(
    private readonly env: NotifyEnv,
    private readonly onClicked: () => void = () => {},
    private readonly onFailed: () => void = () => {},
    private readonly openConv: () => string | null = () => null,
  ) {}

  /** The stored setting (reported after unlock and after each change). Off closes and forgets. */
  setEnabled(on: boolean): void {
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
  onIncoming(
    convId: string, openConv: string | null, historyActive: boolean,
    msgId: string | null = null, text: NotifyText | null = null,
  ): void {
    if (!this.enabled || historyActive) return;
    if (!this.env.hidden() && convId === openConv) return;
    if (this.env.permission() !== "granted") return;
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
  restrict(content: NotifyLevel): void {
    this.content = content;
    this.latest = { msgId: this.latest.msgId, text: allowedText(content, this.latest.text) };
    if (this.shown !== null && !sameText(this.shownText, allowedText(content, this.shownText))) {
      this.shown.close();
      this.shown = null;
      this.shownMsg = null;
      this.shownText = null;
      if (!this.pending) this.chat = null;
    }
  }

  /** The chat of the latest notified message, or of the clicked call notification (null: none, or forgotten). */
  clickedChat(): string | null {
    return this.clicking ?? this.chat;
  }

  /**
   * Every chat a call rings in now, in ring order (the shell's filtered `ringing` list; R11).
   * A chat new since the last list raises CALL_TEXT under CALL_TAG (replacing the call
   * notification shown), whatever the content level and outside the message window: only
   * while on, with the permission granted and the tab hidden (Desktop shows none while its
   * window is active). Its click opens the chat of the ring that raised it (the newest new one).
   * An empty list closes it.
   */
  setCalls(convIds: readonly string[]): void {
    const before = this.calls;
    this.calls = new Set(convIds);
    if (convIds.length === 0) {
      this.closeCall();
      return;
    }
    const fresh = convIds.filter((c) => !before.has(c));
    if (fresh.length === 0) return;
    if (!this.enabled || this.env.permission() !== "granted" || !this.env.hidden()) return;
    this.closeCall();
    const gen = this.gen;
    let mine: { close(): void } | null = null;
    mine = this.env.show(CALL_TEXT, () => this.callClicked(gen, mine), true);
    this.callShown = mine;
    // Desktop opens the ring the notification was raised for: the newest new one (ring order).
    this.callChat = mine === null ? null : fresh[fresh.length - 1]!;
    if (mine === null && !this.failReported) {
      this.failReported = true;
      this.onFailed();
    }
  }

  private closeCall(): void {
    this.callShown?.close();
    this.callShown = null;
    this.callChat = null;
  }

  private callClicked(gen: number, n: { close(): void } | null): void {
    if (gen !== this.gen || !this.enabled || n === null || n !== this.callShown) return;
    const chat = this.callChat;
    this.env.focus();
    this.closeCall();
    if (chat === null) return;
    this.clicking = chat;
    try {
      this.onClicked();
    } finally {
      this.clicking = null;
    }
  }

  /**
   * Message `msgId` was deleted or removed: its notification is taken back (Desktop's
   * `removeBy` on a delete for everyone). A shown one closes; a pending one is dropped.
   */
  forget(msgId: string): void {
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
    if (this.shown === null && !this.pending) this.chat = null;
  }

  /**
   * Chat `convId` left the list (deleted on the phone): its pending notification is dropped
   * and a shown one closes, as forget() does for one message.
   */
  forgetChat(convId: string): void {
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
    if (this.shown === null && !this.pending) this.chat = null;
  }

  /** Close any shown notification, forget the chat and text, cancel the window and stop until re-enabled. */
  clear(): void {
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
    if (this.timer !== null) this.env.clearTimer(this.timer);
    this.timer = null;
    this.closeCall();
    this.calls = new Set();
  }

  private fire(): void {
    this.shown?.close();
    const gen = this.gen;
    let mine: { close(): void } | null = null;
    const text = allowedText(this.content, this.latest.text);
    mine = this.env.show(text ?? FIXED_TEXT, () => this.clicked(gen, mine));
    this.shown = mine;
    this.shownMsg = mine === null ? null : this.latest.msgId;
    this.shownText = mine === null ? null : text;
    this.shownChat = mine === null ? null : this.chat;
    if (mine === null && !this.failReported) {
      this.failReported = true;
      this.onFailed();
      if (gen !== this.gen) return; // the handler turned notifications off
    }
    // The window runs even after a failure: at most one attempt per window.
    this.timer = this.env.setTimer(() => {
      this.timer = null;
      if (!this.pending || gen !== this.gen || this.env.permission() !== "granted") return;
      this.pending = false;
      // The user may have come back to that very chat meanwhile: then nothing to show.
      if (!this.env.hidden() && this.chat === this.openConv()) return;
      this.fire();
    }, NOTIFY_WINDOW_MS);
  }

  private clicked(gen: number, n: { close(): void } | null): void {
    // Stale: an earlier session's notification, or one closed since (replaced, taken back).
    if (gen !== this.gen || !this.enabled || n === null || n !== this.shown) return;
    this.env.focus();
    n?.close();
    this.shown?.close();
    this.shown = null;
    this.shownMsg = null;
    this.shownText = null;
    this.latest = { msgId: null, text: null };
    this.pending = false; // the user is looking now: no trailing replacement
    if (this.chat === null) return;
    this.onClicked();
    this.chat = null;
  }
}
