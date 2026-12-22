// SPDX-License-Identifier: AGPL-3.0-only
// The emoji picker's and the `:shortcode` completion's data and search (facts 6.14), Desktop's
// `packages/emoji` (Emoji.std.ts, EmojiSearch.std.ts, _internal/*) over the generated table
// (../emoji-set.ts) and names (./emoji-names.ts, renderer only). Pure: no DOM. Decoded once, on first use.

import { EMOJI_CATEGORY_SIZES, EMOJI_NAMES } from "./emoji-names.js";
import { parentOf, tableParents } from "../emoji-set.js";

/** Desktop's `Emoji.Category` (Emoji.std.ts L53-62). */
export type EmojiCategory =
  | "SMILIES_AND_PEOPLE" | "ANIMALS_AND_NATURE" | "FOOD_AND_DRINK" | "TRAVEL_AND_PLACES"
  | "ACTIVITIES" | "OBJECTS" | "SYMBOLS" | "FLAGS";

/** The categories in the data's order (generateEmojiData.mts L146-155): the rows' order. */
const DATA_ORDER: readonly EmojiCategory[] = [
  "SMILIES_AND_PEOPLE", "ANIMALS_AND_NATURE", "FOOD_AND_DRINK", "TRAVEL_AND_PLACES",
  "ACTIVITIES", "OBJECTS", "SYMBOLS", "FLAGS",
];

/**
 * The picker's order of the categories (`FunEmojisSectionOrder`,
 * components/fun/constants.dom.tsx L66-79, after This Message and Recents): Activities before
 * Travel & Places.
 */
export const PICKER_CATEGORIES: readonly EmojiCategory[] = Object.freeze([
  "SMILIES_AND_PEOPLE", "ANIMALS_AND_NATURE", "FOOD_AND_DRINK", "ACTIVITIES",
  "TRAVEL_AND_PLACES", "OBJECTS", "SYMBOLS", "FLAGS",
] as const);

/** One parent's search entry (Desktop's `LocaleEntry`, _internal/emojiLocale.std.ts L52-61). */
interface Entry {
  parent: string;
  /** 1-based, in the rows' order (`ALL_PARENTS_WITH_DEFAULT_RANK`). */
  rank: number;
  shortName: string;
  completion: string;
  completionAlts: string[];
  completionWithDiacritics: string;
  completionAltsWithDiacritics: string[];
  emoticon: string | null;
  emoticonAlts: string[];
}

interface Data {
  entries: Entry[];
  byParent: Map<string, Entry>;
  /** `completionToParent` (emojiLocale.std.ts L97-98): the primary name's query to its parent. */
  byCompletion: Map<string, string>;
  categories: Map<EmojiCategory, string[]>;
}

let data: Data | null = null;

/** Desktop's EMOJI_COMPLETION_REGEX (_internal/completion.std.ts L5). */
const COMPLETION_SEP = /(?<!^)[\s,_-]+/g;

/** `_toEmojiCompletionLabel` (completion.std.ts L8-15): shown in the list and tooltips. */
export function toCompletionLabel(shortName: string): string {
  return shortName.normalize().replaceAll(COMPLETION_SEP, "_").toLowerCase();
}

/** `_toEmojiCompletionQuery` (completion.std.ts L18-26): what is matched. */
export function toCompletionQuery(shortName: string): string {
  return shortName.normalize("NFD").replaceAll(/\p{Diacritic}/gu, "").replaceAll(COMPLETION_SEP, " ").toLowerCase();
}

/** `_toEmojiCompletionQueryWithDiacritics` (completion.std.ts L29-36). */
function toQueryWithDiacritics(shortName: string): string {
  return shortName.normalize().replaceAll(COMPLETION_SEP, " ").toLowerCase();
}

function load(): Data {
  if (data) return data;
  const parents = tableParents();
  const rows = EMOJI_NAMES.split("\n");
  if (rows.length !== parents.length) throw new Error("emoji names do not match the table");
  const entries: Entry[] = [];
  const byParent = new Map<string, Entry>();
  const byCompletion = new Map<string, string>();
  rows.forEach((row, i) => {
    const parent = parents[i] ?? "";
    const [names = "", emoticon = "", alts = ""] = row.split("\t");
    const [shortName = "", ...shortNameAlts] = names.split(" ");
    const e: Entry = {
      parent,
      rank: i + 1,
      shortName,
      completion: toCompletionQuery(shortName),
      completionAlts: shortNameAlts.map(toCompletionQuery),
      completionWithDiacritics: toQueryWithDiacritics(shortName),
      completionAltsWithDiacritics: shortNameAlts.map(toQueryWithDiacritics),
      emoticon: emoticon === "" ? null : emoticon,
      emoticonAlts: alts === "" ? [] : alts.split(" "),
    };
    entries.push(e);
    byParent.set(parent, e);
    byCompletion.set(e.completion, parent);
  });
  const categories = new Map<EmojiCategory, string[]>();
  let at = 0;
  DATA_ORDER.forEach((c, i) => {
    const n = EMOJI_CATEGORY_SIZES[i] ?? 0;
    categories.set(c, parents.slice(at, at + n));
    at += n;
  });
  if (at !== parents.length) throw new Error("emoji categories do not match the table");
  data = { entries, byParent, byCompletion, categories };
  return data;
}

/** The parents of `category` in Desktop's order (`Emoji.getCategoryParents`). */
export function categoryParents(category: EmojiCategory): readonly string[] {
  return load().categories.get(category) ?? [];
}

/** The name an emoji is announced by (`Emoji.getDisplayLabel`: its parent's short name). */
export function displayLabel(emoji: string): string {
  const p = parentOf(emoji);
  return (p !== null ? load().byParent.get(p)?.shortName : undefined) ?? "";
}

/** `Emoji.getCompletionLabel`: the display label as `:label:` shows it (without the colons). */
export function completionLabel(emoji: string): string {
  return toCompletionLabel(displayLabel(emoji));
}

/** `Emoji.matchShortName` (Emoji.std.ts L92-99): the parent whose primary name `name` is, or null. */
export function matchShortName(name: string): string | null {
  return load().byCompletion.get(toCompletionQuery(name)) ?? null;
}

/**
 * Desktop's `EmojiSearch.search` (EmojiSearch.std.ts L84-142): parents whose short names or
 * emoticons match `input`, best first, at most `limit`. Prefix matches rank as Desktop's
 * (the primary name with its diacritics in [0,1), without them in [1,2), another name in
 * [2,3) and [3,4), each shorter name first); any other match comes after them in Desktop's
 * default rank. DIFFERS: Desktop finds the other matches with Fuse.js (fuzzy, typos too);
 * here they are the entries with the query (as Desktop matches it, case ignored) inside a name
 * or an emoticon (a query under two characters: at the start only, as Fuse's exact search).
 */
export function searchEmoji(input: string, limit = 200): string[] {
  const trimmed = input.trim();
  if (trimmed === "") return [];
  const { entries } = load();
  const query = toCompletionQuery(trimmed);
  const withDiacritics = toQueryWithDiacritics(trimmed);
  const q = query.substring(0, 32);
  const found = (s: string): boolean => (q.length < 2 ? s.startsWith(q) : s.includes(q));
  const scored: { parent: string; score: number }[] = [];
  for (const item of entries) {
    const altD = item.completionAltsWithDiacritics.find((a) => a.startsWith(withDiacritics));
    const alt = item.completionAlts.find((a) => a.startsWith(query));
    let score: number;
    if (item.completionWithDiacritics.startsWith(withDiacritics)) score = 1 - query.length / item.completion.length;
    else if (item.completion.startsWith(query)) score = 2 - query.length / item.completion.length;
    else if (altD !== undefined) score = 3 - query.length / altD.length;
    else if (alt !== undefined) score = 4 - query.length / alt.length;
    else if (found(item.completion) || item.completionAlts.some(found) ||
      (item.emoticon !== null && found(item.emoticon.toLowerCase())) || item.emoticonAlts.some((e) => found(e.toLowerCase()))) {
      score = 4 + item.rank / entries.length;
    } else continue;
    scored.push({ parent: item.parent, score });
  }
  // Array.prototype.sort is stable: equal scores keep the rows' order, as Desktop's toSorted.
  scored.sort((a, b) => a.score - b.score);
  return scored.slice(0, limit).map((s) => s.parent);
}

// ---- the `:shortcode` completion in the composer (quill/emoji/completion.dom.tsx) ------------

/** Results the completion shows (`EmojiSearch.search(leftTokenText, 10)`, L203). */
export const COMPLETION_RESULTS = 10;
/** Characters after ":" before results show (`leftTokenText.length < 2` resets, L198-201). */
export const COMPLETION_MIN = 2;

/** The left token before the caret (L154): after the start or a space, ":" and name characters, maybe a closing ":". */
const LEFT_TOKEN = /(?<=^|\s):([-+0-9\p{Alpha}_]*)(:?)$/iu;
/** The rest of the token after the caret up to its closing ":" (L155). */
const RIGHT_TOKEN = /^([-+0-9\p{Alpha}_]*):/iu;
/** The token `completeEmoji` replaces (L242): ":" and name characters before the caret. */
const COMPLETE_TOKEN = /:([-+0-9\p{Alpha}_]*)(:?)$/iu;

/** What the completion does for the text around the caret (EmojiCompletion.onTextChange, L140-217). */
export type EmojiAction =
  | { kind: "none" }
  /** Replace [at, end) by `parent` (in the default skin tone), no space after it; the caret after it. */
  | { kind: "insert"; parent: string; at: number; end: number }
  /** Show these parents (best first). */
  | { kind: "results"; parents: string[] };

/**
 * Desktop's `onTextChange` for the composer text `value` with the caret at `caret`:
 * `justPressedColon` when the user is typing ":" now (Desktop's ":" key binding, L82-96; the
 * colon is not in `value` yet). A token closed by ":" (typed, or already there) whose name is
 * an emoji's primary name becomes that emoji; a caret inside ":name:" too; else two or more
 * name characters after ":" show up to COMPLETION_RESULTS results.
 */
export function emojiAction(value: string, caret: number, justPressedColon = false): EmojiAction {
  const left = LEFT_TOKEN.exec(value.slice(0, caret));
  if (!left) return { kind: "none" };
  const token = left[1] ?? "";
  const closed = (left[2] ?? "") !== "";
  if (closed || justPressedColon) {
    const parent = matchShortName(token);
    if (parent === null) return { kind: "none" };
    const colons = closed ? 2 : 1;
    return { kind: "insert", parent, at: caret - token.length - colons, end: caret };
  }
  const right = RIGHT_TOKEN.exec(value.slice(caret));
  if (right) {
    const whole = token + (right[1] ?? "");
    const parent = matchShortName(whole);
    if (parent !== null) return { kind: "insert", parent, at: caret - token.length - 1, end: caret + (right[1] ?? "").length + 1 };
  }
  if (token.length < COMPLETION_MIN) return { kind: "none" };
  const parents = searchEmoji(token, COMPLETION_RESULTS);
  return parents.length > 0 ? { kind: "results", parents } : { kind: "none" };
}

/**
 * Desktop's `completeEmoji` (L228-257): the ":token" before the caret to replace by the chosen
 * result, which is followed by a space (the caret after the space). Null without one.
 */
export function completionRange(value: string, caret: number): { at: number; end: number } | null {
  const m = COMPLETE_TOKEN.exec(value.slice(0, caret));
  if (!m) return null;
  return { at: caret - (m[1] ?? "").length - 1, end: caret };
}
