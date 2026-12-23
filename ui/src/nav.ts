// SPDX-License-Identifier: AGPL-3.0-only
// Shell only (top page): which layout the renderer draws. The shell is the one source of
// truth (plan ruling R1): it reads these media queries on its own window and tells the
// renderer with a "layout" update; the renderer runs no media queries of its own.

import type { Layout } from "./protocol.js";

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
