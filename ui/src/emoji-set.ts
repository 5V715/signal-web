// SPDX-License-Identifier: AGPL-3.0-only
// Desktop's emoji table on the UI side (facts 6.14): the same table as core/src/emoji.rs,
// generated from the same pinned datasource (emoji-table.ts). Which strings are an emoji, the
// parent of a skin-tone variant and the variant of a parent in a skin tone. Static data only:
// nothing is fetched. Decoded once, on first use.

import { EMOJI_TABLE } from "./emoji-table.js";

/**
 * A skin tone: Desktop's `Emoji.SkinTone` by its position in `SKIN_TONE_ORDER`
 * (`packages/emoji/src/Emoji.std.ts` L44-51, L176-183): 0 None, 1..5 Type1..Type5
 * (U+1F3FB..U+1F3FF, light to dark).
 */
export type SkinTone = 0 | 1 | 2 | 3 | 4 | 5;
export const SKIN_TONES: readonly SkinTone[] = Object.freeze([0, 1, 2, 3, 4, 5] as const);

interface Table {
  /** The parents in Desktop's order. */
  parents: string[];
  /** A parent's five one-tone variants (Type1..Type5), when it has skin tones. */
  tones: Map<string, readonly string[]>;
  /** Every emoji of the table and its parent (a parent is its own). */
  parentOf: Map<string, string>;
}

let table: Table | null = null;

const TONE_CHARS = ["\u{1F3FB}", "\u{1F3FC}", "\u{1F3FD}", "\u{1F3FE}", "\u{1F3FF}"] as const;

/** A template's code points with `slots` filled in. */
function expand(template: string, slots: Readonly<Record<string, string>>): string {
  let s = "";
  for (const c of template.split("-")) s += slots[c] ?? String.fromCodePoint(parseInt(c, 16));
  return s;
}

function load(): Table {
  if (table) return table;
  const parents: string[] = [];
  const tones = new Map<string, readonly string[]>();
  const parentOf = new Map<string, string>();
  for (const row of EMOJI_TABLE.split("\n")) {
    const [cps = "", same, mixed] = row.split("\t");
    const parent = expand(cps, {});
    parents.push(parent);
    parentOf.set(parent, parent);
    if (same === undefined) continue;
    // "*": the tone after the first code point, in place of an U+FE0F there.
    const rest = cps.split("-").slice(1);
    const tpl = same === "*" ? [cps.split("-")[0], "T", ...(rest[0] === "fe0f" ? rest.slice(1) : rest)].join("-") : same;
    const one = TONE_CHARS.map((t) => expand(tpl, { T: t }));
    tones.set(parent, Object.freeze(one));
    for (const v of one) parentOf.set(v, parent);
    if (mixed === undefined) continue;
    for (const a of TONE_CHARS) {
      for (const b of TONE_CHARS) if (a !== b) parentOf.set(expand(mixed, { A: a, B: b }), parent);
    }
  }
  table = { parents, tones, parentOf };
  return table;
}

/** Whether `s` is exactly one emoji of the table (core `emoji::is_emoji`, Desktop's `Emoji.isEmoji`). */
export function isTableEmoji(s: unknown): boolean {
  return typeof s === "string" && load().parentOf.has(s);
}

/** The parent of emoji `s` (itself for a parent), null for anything else (core `emoji::parent`). */
export function parentOf(s: string): string | null {
  return load().parentOf.get(s) ?? null;
}

/** The parents in Desktop's order (its `categories`, each in `sort_order`). */
export function tableParents(): readonly string[] {
  return load().parents;
}

/** Whether `parent` has skin-tone variants (Desktop's `Emoji.hasSkinToneVariants`). */
export function hasSkinTones(parent: string): boolean {
  return load().tones.has(parent);
}

/**
 * `parent` in skin tone `tone` (Desktop's `Emoji.getVariant`): the parent for None or for an
 * emoji without skin tones, else its one-tone variant.
 */
export function variantOf(parent: string, tone: SkinTone): string {
  if (tone === 0) return parent;
  return load().tones.get(parent)?.[tone - 1] ?? parent;
}

/** Every emoji of the table, parents first (for the tests). */
export function allTableEmoji(): string[] {
  return [...load().parentOf.keys()];
}
