// SPDX-License-Identifier: AGPL-3.0-only
// Content-free notifications for new incoming messages (shell only; the renderer never
// touches the Notification API). Every notification is the same fixed text: no name, text,
// id or count ever reaches the operating system. The chat to open on a click is kept here,
// in memory only. The browser API is injected (NotifyEnv) so this is testable;
// browserNotifyEnv is the real one.

import type { Message } from "./protocol.js";

/** The one notification there is (fixed text; nothing of a message). */
export const NOTIFY_TITLE = "Signal";
export const NOTIFY_BODY = "New message";
/** One tag: each notification replaces the previous one in the OS, they never pile up. */
export const NOTIFY_TAG = "signal-web";
/** At most one notification per this window; later messages replace it once it ends. */
export const NOTIFY_WINDOW_MS = 5000;
/**
 * A message whose (sender) timestamp is older than this before notifications were turned on
 * never notifies: updates of history (a media load, a keep) come as live message events too.
 */
export const NOTIFY_MAX_AGE_MS = 10 * 60 * 1000;
/** Message ids remembered as already seen (an update of one never notifies again). */
export const NOTIFY_SEEN_MAX = 2000;

export type NotifyPermission = "default" | "granted" | "denied" | "unsupported";

export interface NotifyEnv {
  permission(): NotifyPermission;
  /** Ask the browser; rejects if it refuses (e.g. no user activation) or there is no API. */
  request(): Promise<"default" | "granted" | "denied">;
  /** Show the fixed notification; `onClick` runs on its click. */
  show(onClick: () => void): { close(): void };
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
  show: () => ({ close() {} }),
  hidden: () => false,
  focus() {},
  now: () => Date.now(),
  setTimer: (fn, ms) => setTimeout(fn, ms),
  clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
};

interface NotificationLike { onclick: ((this: unknown, ev: unknown) => unknown) | null; close(): void }
interface NotificationCtor {
  readonly permission: string;
  requestPermission(): Promise<string> | undefined;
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
    request: async () => {
      if (!N) throw new Error("notifications are not supported");
      const r = await N.requestPermission(); // throws/rejects without a gesture in some browsers
      return r === "granted" || r === "denied" ? r : "default";
    },
    show: (onClick) => {
      if (!N) return { close() {} };
      let n: NotificationLike;
      try {
        // Fixed text only; no data, icon, image, badge, actions or timestamp.
        n = new N(NOTIFY_TITLE, { body: NOTIFY_BODY, tag: NOTIFY_TAG, silent: false });
      } catch {
        return { close() {} }; // e.g. a browser that only allows them from a service worker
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
  private enabledAt = 0;
  private shown: { close(): void } | null = null;
  private timer: unknown = null;
  private pending = false;
  private chat: string | null = null;
  /** Bumped by clear(): a click on a notification of an earlier session does nothing. */
  private gen = 0;
  private readonly seen = new Set<string>();

  /** `onClicked`: a current notification was clicked (read the chat with clickedChat()). */
  constructor(private readonly env: NotifyEnv, private readonly onClicked: () => void = () => {}) {}

  /** The stored setting (reported after unlock and after each change). Off closes and forgets. */
  setEnabled(on: boolean): void {
    if (!on) {
      this.clear();
      return;
    }
    if (!this.enabled) this.enabledAt = this.env.now();
    this.enabled = true;
  }

  /**
   * A messages event. Notifies only while on, for a live (`append`) event outside a history
   * import with an incoming message not seen before and not older than NOTIFY_MAX_AGE_MS
   * before notifications were turned on, if the tab is hidden or `convId` is not the open
   * chat, and the browser permission is granted. At most one per NOTIFY_WINDOW_MS.
   */
  onMessages(convId: string, items: readonly Message[], append: boolean, openConv: string | null, historyActive: boolean): void {
    if (!this.enabled) return;
    let fresh = false;
    for (const m of items) {
      const isNew = !this.seen.has(m.id);
      if (isNew) this.remember(m.id);
      if (isNew && m.outgoing === false && m.ts >= this.enabledAt - NOTIFY_MAX_AGE_MS) fresh = true;
    }
    if (!append || historyActive || !fresh) return;
    if (!this.env.hidden() && convId === openConv) return;
    if (this.env.permission() !== "granted") return;
    this.chat = convId;
    if (this.timer !== null) {
      this.pending = true;
      return;
    }
    this.fire();
  }

  /** The chat of the latest notified message (null: none, or forgotten). */
  clickedChat(): string | null {
    return this.chat;
  }

  /** Close any shown notification, forget the chat, cancel the window and stop until re-enabled. */
  clear(): void {
    this.gen++;
    this.enabled = false;
    this.shown?.close();
    this.shown = null;
    this.chat = null;
    this.pending = false;
    this.seen.clear();
    if (this.timer !== null) this.env.clearTimer(this.timer);
    this.timer = null;
  }

  private remember(id: string): void {
    this.seen.add(id);
    if (this.seen.size > NOTIFY_SEEN_MAX) {
      const oldest = this.seen.values().next().value;
      if (oldest !== undefined) this.seen.delete(oldest);
    }
  }

  private fire(): void {
    this.shown?.close();
    const gen = this.gen;
    let mine: { close(): void } | null = null;
    mine = this.env.show(() => this.clicked(gen, mine));
    this.shown = mine;
    this.timer = this.env.setTimer(() => {
      this.timer = null;
      if (!this.pending || gen !== this.gen || this.env.permission() !== "granted") return;
      this.pending = false;
      this.fire();
    }, NOTIFY_WINDOW_MS);
  }

  private clicked(gen: number, n: { close(): void } | null): void {
    if (gen !== this.gen || !this.enabled) return; // stale: an earlier session's notification
    this.env.focus();
    n?.close();
    this.shown?.close();
    this.shown = null;
    this.pending = false; // the user is looking now: no trailing replacement
    if (this.chat === null) return;
    this.onClicked();
    this.chat = null;
  }
}
