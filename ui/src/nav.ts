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
type Entry = { nav: NavState["nav"]; n: number };
type Op = { op: "push"; level: NavLevel } | { op: "back" } | { op: "pushDialog" } | { op: "closeDialog" };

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

/**
 * The entries this page pushed (the base first) and the traversals it is waiting for.
 * Every go() is answered by one popstate, so a popstate while some are unanswered is one of
 * those; anything else is the user's back (or forward). Calls made while a go() is
 * unanswered, and renderer calls while a shell dialog is on top, wait in a queue.
 */
export class NavHistory {
  private entries: Entry[] = [];
  private pending = 0;
  private queue: Op[] = [];
  private next = 1;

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

  /** Back to the base entry (lock, desktop, the chats screen left); nobody is told. */
  collapse(): void {
    this.queue = [];
    const d = this.entries.length - 1;
    this.entries = this.entries.slice(0, 1);
    if (d > 0) {
      this.h.go(-d);
      this.pending++;
    }
  }

  /** For tests: the entries' levels, the base first. */
  levels(): NavState["nav"][] {
    return this.entries.map((e) => e.nav);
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

  private blocked(o: Op): boolean {
    if (this.pending > 0) return true;
    const renderer = o.op === "push" || o.op === "back";
    return renderer && this.top().nav === "dialog";
  }

  private call(o: Op): void {
    // With no go() unanswered, only renderer calls wait (behind a dialog): a dialog call
    // runs at once, and may unblock them.
    const dialogOp = o.op === "pushDialog" || o.op === "closeDialog";
    if (this.pending > 0 || (!dialogOp && (this.queue.length > 0 || this.blocked(o)))) {
      this.queue.push(o);
      return;
    }
    this.run(o);
    this.drain();
  }

  /** Run the queued calls in order, as far as nothing blocks them. */
  private drain(): void {
    while (this.queue.length > 0 && !this.blocked(this.queue[0]!)) this.run(this.queue.shift()!);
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
      case "back":
      case "closeDialog": {
        const want = o.op === "back" ? top.nav !== "base" && top.nav !== "dialog" : top.nav === "dialog";
        if (!want) return;
        this.entries.pop();
        this.h.go(-1);
        this.pending++;
        return;
      }
    }
  }

  private add(nav: NavState["nav"]): void {
    const e = this.fresh(nav);
    this.entries.push(e);
    this.h.push(this.state(e));
  }

  private popped(raw: unknown): void {
    if (this.pending > 0) {
      this.pending--;
      this.drain();
      return;
    }
    // The user's back (or forward).
    const s = navStateOf(raw);
    const i = s === null ? -1 : this.entries.findIndex((e) => e.n === s.n && e.nav === s.nav);
    if (i === this.entries.length - 1) {
      this.drain();
      return;
    }
    const dropped = this.entries.slice(i < 0 ? 1 : i + 1);
    if (i < 0) {
      // Unknown (before a reload, or a popped entry stepped onto): the base, never a reopen.
      this.entries = [this.fresh("base")];
      this.h.replace(this.state(this.entries[0]!));
    } else {
      this.entries = this.entries.slice(0, i + 1);
    }
    if (dropped.some((e) => e.nav === "dialog")) this.onDialogBack();
    if (dropped.some((e) => e.nav !== "dialog")) {
      const lvl = [...this.entries].reverse().find((e) => e.nav !== "base" && e.nav !== "dialog");
      this.onLevel(lvl ? (lvl.nav as NavLevel) : "list");
    }
    this.drain();
  }
}
