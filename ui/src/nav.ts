// SPDX-License-Identifier: AGPL-3.0-only
// Shell only (top page): which layout the renderer draws. The shell is the one source of
// truth (plan ruling R1): it reads these media queries on its own window and tells the
// renderer with a "layout" update; the renderer runs no media queries of its own.

import { NAV_LEVELS, type Layout, type NavLevel } from "./protocol.js";

/** The phone layout: a narrow window, whatever the pointer (a narrow desktop window too). */
export const PHONE_QUERY = "(max-width: 600px)";
/** The tablet layout: wider, with a coarse pointer and no hover (a fine pointer or hover is desktop). */
export const TABLET_QUERY = "(min-width: 600.02px) and (pointer: coarse) and (hover: none)";
/** Touch interactions: a coarse pointer (only in the phone and tablet layouts). */
export const COARSE_QUERY = "(pointer: coarse)";

/** The layout and touch for the queries that match now. */
export function layoutOf(matches: (q: string) => boolean): { mode: Layout; touch: boolean } {
  const mode: Layout = matches(PHONE_QUERY) ? "phone" : matches(TABLET_QUERY) ? "tablet" : "desktop";
  return { mode, touch: mode !== "desktop" && matches(COARSE_QUERY) };
}

/** What the shell needs to know of its window's media queries. */
export interface LayoutEnv {
  matches(q: string): boolean;
  /** `fn` runs on a change of any of the three queries until the returned function is called. */
  onChange(fn: () => void): () => void;
}

/** The queries of `win` (the top window), live. */
export function browserLayoutEnv(win: Window): LayoutEnv {
  const lists = new Map<string, MediaQueryList>();
  for (const q of [PHONE_QUERY, TABLET_QUERY, COARSE_QUERY]) lists.set(q, win.matchMedia(q));
  return {
    matches: (q) => lists.get(q)?.matches === true,
    onChange: (fn) => {
      const listener = (): void => fn();
      for (const l of lists.values()) l.addEventListener("change", listener);
      return () => { for (const l of lists.values()) l.removeEventListener("change", listener); };
    },
  };
}

/** No query ever matches: the desktop layout (the default when ShellEnv.layout is absent). */
export const DESKTOP_LAYOUT_ENV: LayoutEnv = Object.freeze({
  matches: () => false,
  onChange: () => () => {},
});

// ---- history: the back chain (phone and tablet) ------------------------------------------
// The shell owns `history`: the renderer only reports the levels it opened or closed (no ids)
// and is told the level a user back landed on. A state is exactly { nav, n }: no chat id,
// name or content, and never a URL.

/** One history entry's state: its level and a counter per page load (nothing else). */
export type NavState = { nav: "base" | NavLevel | "dialog"; n: number };

/** What the shell needs of the top window's session history. */
export interface HistoryEnv {
  state(): unknown;
  push(s: NavState): void;
  replace(s: NavState): void;
  go(delta: number): void;
  onPop(fn: (state: unknown) => void): void;
}

/** The top window's history: pushState and replaceState with no URL argument, ever. */
export function browserHistoryEnv(win: Window): HistoryEnv {
  return {
    state: () => win.history.state as unknown,
    push: (s) => win.history.pushState(s, ""),
    replace: (s) => win.history.replaceState(s, ""),
    go: (d) => win.history.go(d),
    onPop: (fn) => win.addEventListener("popstate", (e) => fn((e as PopStateEvent).state)),
  };
}

const RANK: Readonly<Record<NavLevel, number>> = Object.freeze({ chat: 1, viewer: 2, sheet: 3 });
/** Calls kept waiting at most; beyond it the oldest renderer call goes (never a shell one). */
export const NAV_QUEUE_MAX = 8;
type Entry = { nav: NavState["nav"]; n: number };
type Op = { op: "push"; level: NavLevel } | { op: "back" } | { op: "pushDialog" } | { op: "closeDialog" } |
  { op: "keepDialog" } | { op: "collapse" };
const fromRenderer = (o: Op): boolean => o.op === "push" || o.op === "back";

/** A state this page made: exactly { nav, n } with a known level and an integer counter. */
function navStateOf(x: unknown): NavState | null {
  if (typeof x !== "object" || x === null || Array.isArray(x)) return null;
  const o = x as Record<string, unknown>;
  const keys = Object.keys(o);
  if (keys.length !== 2 || !keys.includes("nav") || !keys.includes("n")) return null;
  const nav = o.nav;
  const ok = nav === "base" || nav === "dialog" || (typeof nav === "string" && (NAV_LEVELS as readonly string[]).includes(nav));
  return ok && Number.isSafeInteger(o.n) ? { nav: nav as NavState["nav"], n: o.n as number } : null;
}

/** A random counter base per page load (< 2^31): an entry of an earlier load never matches. */
function randomBase(): number {
  return globalThis.crypto.getRandomValues(new Uint32Array(1))[0]! >>> 1;
}

/**
 * The entries this page pushed (the base first) and the traversals it is waiting for.
 *
 * - Each go() expects to land on a known entry (`expect`): a popstate there answers it (and
 *   any older one a browser dropped); any other popstate is the user's back (or forward).
 * - Calls made while a go() is unanswered, and renderer calls while a shell dialog is on top,
 *   wait in a queue of at most NAV_QUEUE_MAX (the oldest renderer call goes first).
 * - The browser may drop history calls silently (Chrome's flooding guard): a push counts only
 *   once the browser holds it, and a go() is only issued from the entry the model is on, so
 *   no go() ever reaches past the entries the browser holds (never out of the app).
 *
 * Known limit: a renderer report crossing a shell message in flight (a navLevel, or a quick
 * desktop -> phone -> desktop) can leave the history one entry off the renderer: one back
 * then does nothing, or closes two levels. Worse, a user back within milliseconds of a lock
 * (or any collapse) can land first: the relative go(-d) then steps from that lower entry, past
 * the base entry, so the browser leaves the app (or closes the installed one). Nothing leaks
 * and the lock still holds; nothing ever reopens. keepDialog's go(1) can be dropped by the
 * browser, or raced by another back: the dialog (the voice strip while sending) is then left
 * without an entry, so the next back closes the chat level under it.
 */
export class NavHistory {
  private entries: Entry[] = [];
  private expect: number[] = [];
  private queue: Op[] = [];
  private next = randomBase();
  /**
   * While a user back's onDialogBack runs: the dialog entry it took, and the entry below it the
   * browser landed on (keepDialog steps forward to it again).
   */
  private taken: { entry: Entry; below: number } | null = null;

  constructor(
    private readonly h: HistoryEnv,
    private readonly onLevel: (top: "list" | NavLevel) => void,
    private readonly onDialogBack: () => void,
  ) {
    h.onPop((s) => this.popped(s));
  }

  /** The page's entry becomes the base. */
  start(): void {
    this.entries = [this.fresh("base")];
    this.h.replace(this.state(this.entries[0]!));
  }

  /** The renderer opened `level` (refused unless it ranks above its top entry). */
  push(level: NavLevel): void { this.call({ op: "push", level }); }
  /** The renderer closed its top level itself. */
  back(): void { this.call({ op: "back" }); }
  /** A shell dialog opened. */
  pushDialog(): void { this.call({ op: "pushDialog" }); }
  /** The shell dialog was closed by its own buttons (or by the shell). */
  closeDialog(): void { this.call({ op: "closeDialog" }); }
  /**
   * From onDialogBack: the dialog stays, so the browser steps forward to its own entry again
   * (go(1)). Never a push: one made from popstate, without user activation, would have Chrome's
   * back button skip the entry below (history-manipulation intervention, facts 10.6). If the
   * back went further than the dialog's entry, nothing (the dialog then has no entry).
   */
  keepDialog(): void { this.call({ op: "keepDialog" }); }

  /**
   * Back to the base entry (lock, desktop, the chats screen left); nobody is told. What was
   * queued goes; with a go() unanswered it waits for the answers first.
   */
  collapse(): void {
    this.queue = [];
    if (this.expect.length > 0) this.queue.push({ op: "collapse" });
    else this.run({ op: "collapse" });
  }

  /** For tests: the entries' levels, the base first. */
  levels(): NavState["nav"][] {
    return this.entries.map((e) => e.nav);
  }

  /** For tests: how many calls wait. */
  queued(): number {
    return this.queue.length;
  }

  private fresh(nav: NavState["nav"]): Entry {
    return { nav, n: this.next++ };
  }

  private state(e: Entry): NavState {
    return { nav: e.nav, n: e.n };
  }

  private top(): Entry {
    return this.entries[this.entries.length - 1]!;
  }

  /** Waits: a go() is unanswered, or a renderer call meets a dialog on top. */
  private blocked(o: Op): boolean {
    if (this.expect.length > 0) return true;
    return fromRenderer(o) && this.top().nav === "dialog";
  }

  private call(o: Op): void {
    // With no go() unanswered, only renderer calls wait (behind a dialog): a dialog call
    // runs at once, and may unblock them.
    if (this.expect.length > 0 || (fromRenderer(o) && (this.queue.length > 0 || this.blocked(o)))) {
      this.enqueue(o);
      return;
    }
    this.run(o);
    this.drain();
  }

  /**
   * Queue `o`. Dialog calls coalesce (a close cancels the open queued right before it; the same
   * call twice is one); beyond NAV_QUEUE_MAX the oldest renderer call goes, then the oldest
   * dialog call, never a collapse.
   */
  private enqueue(o: Op): void {
    if (o.op === "pushDialog" || o.op === "closeDialog") {
      const last = [...this.queue].reverse().find((x) => x.op === "pushDialog" || x.op === "closeDialog");
      if (last?.op === o.op) return;
      if (o.op === "closeDialog" && this.queue[this.queue.length - 1]?.op === "pushDialog") {
        this.queue.pop();
        return;
      }
    }
    this.queue.push(o);
    while (this.queue.length > NAV_QUEUE_MAX) {
      let i = this.queue.findIndex(fromRenderer);
      if (i < 0) i = this.queue.findIndex((x) => x.op !== "collapse");
      if (i < 0) break;
      this.queue.splice(i, 1);
    }
  }

  /** Run the queued calls in order, as far as nothing blocks them; a shell call passes a waiting renderer call. */
  private drain(): void {
    while (this.queue.length > 0 && this.expect.length === 0) {
      const i = this.blocked(this.queue[0]!) ? this.queue.findIndex((o) => !fromRenderer(o)) : 0;
      if (i < 0) return;
      this.run(this.queue.splice(i, 1)[0]!);
    }
  }

  /**
   * Is the browser on the model's top entry? If it is on a lower one (a traversal the model
   * missed), the model drops what is above it. False: it is elsewhere, so no go() now.
   */
  private onTop(): boolean {
    const s = navStateOf(this.h.state());
    const i = s === null ? -1 : this.entries.findIndex((e) => e.n === s.n && e.nav === s.nav);
    if (i < 0) return false;
    if (i < this.entries.length - 1) this.drop(i);
    return true;
  }

  /** Go back `d` entries, to the model's top (already popped to it). */
  private goBack(d: number): void {
    this.h.go(-d);
    this.expect.push(this.top().n);
  }

  private run(o: Op): void {
    const top = this.top();
    switch (o.op) {
      case "push": {
        const below = top.nav === "base" ? 0 : RANK[top.nav as NavLevel];
        if (RANK[o.level] <= below) return;
        this.add(o.level);
        return;
      }
      case "pushDialog":
        if (top.nav !== "dialog") this.add("dialog");
        return;
      case "keepDialog": {
        const t = this.taken;
        this.taken = null;
        if (t === null || top.n !== t.below || !this.onTop() || this.top().n !== t.below) return;
        this.entries.push(t.entry);
        this.h.go(1);
        this.expect.push(t.entry.n);
        return;
      }
      case "back":
      case "closeDialog": {
        const want = (t: Entry): boolean => o.op === "back" ? t.nav !== "base" && t.nav !== "dialog" : t.nav === "dialog";
        if (!want(top)) return;
        const synced = this.onTop();
        if (!want(this.top())) return; // the browser is below it already
        this.entries.pop();
        if (synced) this.goBack(1);
        return;
      }
      case "collapse": {
        const synced = this.onTop();
        const d = this.entries.length - 1;
        this.entries = this.entries.slice(0, 1);
        if (synced && d > 0) this.goBack(d);
        return;
      }
    }
  }

  private add(nav: NavState["nav"]): void {
    const e = this.fresh(nav);
    this.h.push(this.state(e));
    // Counted only if the browser took it (it may drop calls silently).
    const now = navStateOf(this.h.state());
    if (now !== null && now.n === e.n && now.nav === e.nav) this.entries.push(e);
  }

  /** Keep the entries up to `i`; tell whoever owned what was dropped. */
  private drop(i: number): void {
    const dropped = this.entries.slice(i + 1);
    this.entries = this.entries.slice(0, i + 1);
    this.told(dropped);
  }

  private told(dropped: readonly Entry[]): void {
    if (dropped.some((e) => e.nav === "dialog")) this.onDialogBack();
    if (dropped.some((e) => e.nav !== "dialog")) {
      const lvl = [...this.entries].reverse().find((e) => e.nav !== "base" && e.nav !== "dialog");
      // The renderer follows this level: what it asked for before it was told is void.
      this.queue = this.queue.filter((o) => !fromRenderer(o));
      this.onLevel(lvl ? (lvl.nav as NavLevel) : "list");
    }
  }

  private popped(raw: unknown): void {
    const s = navStateOf(raw);
    // An answer: the entry a go() was to land on (older ones the browser dropped go with it).
    const j = s === null ? -1 : this.expect.indexOf(s.n);
    if (j >= 0) {
      this.expect.splice(0, j + 1);
      this.drain();
      return;
    }
    // The user's back (or forward). A go() still unanswered then was dropped by the browser
    // (or races this traversal, the known limit): the model resyncs on where the user landed.
    this.expect = [];
    const i = s === null ? -1 : this.entries.findIndex((e) => e.n === s.n && e.nav === s.nav);
    if (i === this.entries.length - 1) {
      this.drain();
      return;
    }
    if (i < 0) {
      // Unknown (an earlier load, or a popped entry stepped onto): the base, never a reopen.
      const dropped = this.entries.slice(1);
      this.entries = [this.fresh("base")];
      this.h.replace(this.state(this.entries[0]!));
      this.told(dropped);
    } else {
      // Only the dialog's entry was taken: onDialogBack may keep it (keepDialog).
      const top = this.top();
      if (i === this.entries.length - 2 && top.nav === "dialog") this.taken = { entry: top, below: this.entries[i]!.n };
      try {
        this.drop(i);
      } finally {
        this.taken = null;
      }
    }
    this.drain();
  }
}
