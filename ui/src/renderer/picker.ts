// SPDX-License-Identifier: AGPL-3.0-only
// The emoji picker (facts 6.14): Desktop's FunPanelEmojis (components/fun/panels/
// FunPanelEmojis.dom.tsx) with its search, category bar, sections (This Message, Recently
// Used, the categories), skin tones (FunSkinTones.dom.tsx) and grid keyboard
// (keyboard/GridKeyboardDelegate.dom.tsx). Emoji are text in the system font. Every emoji
// shown comes from the generated table (or, for This Message, is checked against it); every
// text is a constant; the DOM is built with textContent only.

import { hasSkinTones, isTableEmoji, parentOf, variantOf, type SkinTone } from "../emoji-set.js";
import { PICKER_CATEGORIES, categoryParents, completionLabel, displayLabel, searchEmoji, type EmojiCategory } from "./emoji.js";
import { el } from "./render.js";
import { EMOJI_TEXT } from "./texts.js";

/** Desktop's EMOJI_GRID_COLUMNS (FunPanelEmojis.dom.tsx L104). */
export const PICKER_COLUMNS = 8;
/** Desktop's PAGE_MARGIN (GridKeyboardDelegate L16): "near the edge" is within 25% of the viewport. */
const PAGE_MARGIN = 0.25;
/** Desktop's scrollPaddingStart / scrollPaddingEnd (useFunVirtualGrid L455-456), px. */
const SCROLL_PADDING = 20;
/** Desktop's EMOJI_GRID_SECTION_GAP (FunPanelEmojis.dom.tsx L108): the scroll observer's root margin. */
const SECTION_GAP = 20;
/** Desktop's FunSubNav__ScrollerViewport scroll-padding (FunSubNav.scss L82): the bar's selected entry keeps it. */
const NAV_SCROLL_PADDING = 100;

/** The bar's glyph per entry (Desktop draws icons; here an emoji of the table, hidden from screen readers). */
const NAV_GLYPH: Readonly<Record<"Recents" | EmojiCategory, string>> = Object.freeze({
  Recents: "\u{1F552}",
  SMILIES_AND_PEOPLE: "\u{1F600}",
  ANIMALS_AND_NATURE: "\u{1F43B}",
  FOOD_AND_DRINK: "\u{1F354}",
  ACTIVITIES: "\u26BD",
  TRAVEL_AND_PLACES: "\u{1F697}",
  OBJECTS: "\u{1F4A1}",
  SYMBOLS: "\u{1F523}",
  FLAGS: "\u{1F3F3}\uFE0F",
});

type SectionId = "SearchResults" | "ThisMessage" | "Recents" | EmojiCategory;

export interface EmojiPickerOptions {
  /** The picker's accessible name: the label of the button that opened it (Desktop's aria-labelledby). */
  label: string;
  /** The default skin tone (null: none chosen yet). */
  skinTone: SkinTone | null;
  /** The recent emoji (parents), as they were when the picker opened (Desktop freezes them, L182-184). */
  recents: readonly string[];
  /** A reaction picker's "This Message": the message's reactions (variants). */
  messageEmojis?: readonly string[];
  /** Close after any pick (the reaction picker); else only after a pick by keyboard (Desktop's L308-318, L565-567). */
  closeOnSelect: boolean;
  /** An emoji (a variant of the table) was picked; `close`: the picker closes now. */
  onSelect(emoji: string, close: boolean): void;
  /** A default skin tone was chosen. */
  onSkinTone(tone: SkinTone): void;
  /** Escape: close the picker. */
  onClose(): void;
}

export interface EmojiPicker {
  node: HTMLElement;
  /** Focus the search field (Desktop's autoFocus). */
  focus(): void;
}

/** A cell: its section, row and column there, and its row counted across all sections. */
interface Cell { section: number; row: number; col: number; grow: number; button: HTMLButtonElement }

let pickerIds = 0;

/** The emoji picker's panel (a `role=dialog` labelled by `label`; the caller places it). */
export function renderEmojiPicker(o: EmojiPickerOptions, doc: Document = document): EmojiPicker {
  const id = `emoji-picker-${++pickerIds}`;
  let tone: SkinTone | null = o.skinTone;
  let search = "";
  let focusedKey: string | null = null;
  let selected: SectionId = o.recents.length > 0 ? "Recents" : "SMILIES_AND_PEOPLE";
  let cells: Cell[] = [];
  let popover: { node: HTMLElement; back: HTMLElement } | null = null;
  const recents = o.recents.filter((e) => parentOf(e) === e);
  const messageEmojis = (o.messageEmojis ?? []).filter((e) => isTableEmoji(e)).filter((e, i, a) => a.indexOf(e) === i);

  const node = el("div", "emoji-picker", "", doc);
  node.setAttribute("role", "dialog");
  node.setAttribute("aria-label", o.label);
  const head = el("div", "emoji-head", "", doc);
  const searchLabel = el("label", "vh", EMOJI_TEXT.searchLabel, doc);
  const input = el("input", "emoji-search", "", doc);
  input.id = `${id}-search`;
  searchLabel.setAttribute("for", input.id);
  input.setAttribute("type", "search");
  input.setAttribute("placeholder", EMOJI_TEXT.searchPlaceholder);
  input.setAttribute("autocomplete", "off");
  input.setAttribute("spellcheck", "false");
  input.maxLength = 64;
  head.append(searchLabel, input);
  const nav = el("div", "emoji-nav", "", doc);
  nav.setAttribute("role", "listbox");
  nav.setAttribute("aria-label", EMOJI_TEXT.navLabel);
  nav.setAttribute("aria-orientation", "horizontal");
  const body = el("div", "emoji-body", "", doc);
  node.append(head, nav, body);
  // Desktop's FunSubNav (FunSubNav.dom.tsx L72-83): its scrollbar is hidden, so the wheel scrolls
  // the bar sideways, instantly, by deltaX + deltaY.
  nav.addEventListener("wheel", (e) => {
    const w = e as WheelEvent;
    e.preventDefault();
    nav.scrollBy?.({ left: w.deltaX + w.deltaY, behavior: "instant" });
  }, { passive: false });

  const sectionsNow = (): { id: SectionId; emojis: string[] }[] => {
    const t = tone ?? 0;
    const q = search.trim();
    if (q !== "") return [{ id: "SearchResults", emojis: searchEmoji(q).map((p) => variantOf(p, t)) }];
    const out: { id: SectionId; emojis: string[] }[] = [];
    if (messageEmojis.length > 0) out.push({ id: "ThisMessage", emojis: [...messageEmojis] });
    if (recents.length > 0) out.push({ id: "Recents", emojis: recents.map((p) => variantOf(p, t)) });
    for (const c of PICKER_CATEGORIES) out.push({ id: c, emojis: categoryParents(c).map((p) => variantOf(p, t)) });
    return out;
  };

  function drawNav(): void {
    nav.hidden = search !== "";
    const ids: ("Recents" | EmojiCategory)[] = [...(recents.length > 0 ? ["Recents" as const] : []), ...PICKER_CATEGORIES];
    const opts = ids.map((sid) => {
      const b = el("div", "emoji-nav-item", "", doc);
      b.setAttribute("role", "option");
      b.setAttribute("aria-label", EMOJI_TEXT.nav[sid]);
      b.setAttribute("title", EMOJI_TEXT.nav[sid]);
      b.setAttribute("aria-selected", sid === selected ? "true" : "false");
      b.setAttribute("tabindex", sid === selected ? "0" : "-1");
      const g = el("span", "", NAV_GLYPH[sid], doc);
      g.setAttribute("aria-hidden", "true");
      b.appendChild(g);
      b.addEventListener("click", () => goTo(sid));
      return b;
    });
    if (!opts.some((b) => b.getAttribute("tabindex") === "0")) opts[0]?.setAttribute("tabindex", "0");
    opts.forEach((b, i) => b.addEventListener("keydown", (e) => {
      const k = (e as KeyboardEvent).key;
      const n = opts.length;
      const to = k === "ArrowRight" ? (i + 1) % n : k === "ArrowLeft" ? (i - 1 + n) % n : k === "Home" ? 0 : k === "End" ? n - 1 : -1;
      if (to >= 0) {
        e.preventDefault();
        opts.forEach((x, j) => x.setAttribute("tabindex", j === to ? "0" : "-1"));
        opts[to]?.focus?.();
      } else if (k === "Enter" || k === " ") {
        e.preventDefault();
        goTo(ids[i] ?? "SMILIES_AND_PEOPLE");
      }
    }));
    nav.replaceChildren(...opts);
    navToSelected();
  }

  /**
   * Desktop's FunSubNavListBoxItemButton (FunSubNav.dom.tsx L230-240): the selected entry is
   * scrolled into view, inline "nearest", behavior "smooth", within the viewport's 100 px scroll
   * padding (FunSubNav.scss L82). Done on the bar alone (nav.scrollTo), so no other scroll
   * container moves (scrollIntoView would scroll all). The position is CSSOM's "nearest" for the
   * optimal viewing region (the bar inset by the padding, no narrower than nothing), which is
   * what Chrome does, also on a bar too narrow for the padding (checked in Chrome at 120 to 300
   * px). With prefers-reduced-motion: at once.
   */
  function navToSelected(): void {
    const w = nav.clientWidth || 0;
    const sel = nav.querySelector<HTMLElement>("[aria-selected=true]");
    const r = sel?.getBoundingClientRect?.();
    if (w <= 0 || !r || r.width <= 0) return;
    const sl = nav.scrollLeft || 0;
    const left = r.left - (nav.getBoundingClientRect?.().left ?? 0) + sl;
    const right = left + r.width;
    // The optimal viewing region: [a, b], b never before a.
    const a = sl + Math.min(NAV_SCROLL_PADDING, w);
    const b = Math.max(a, sl + w - NAV_SCROLL_PADDING);
    const outA = left < a;
    const outB = right > b;
    const wider = r.width > b - a;
    let to = sl;
    if (outA && outB) to = sl; // it covers the region: stays
    else if ((outA && !wider) || (outB && wider)) to = sl + left - a;
    else if (outA || outB) to = sl + right - b;
    to = Math.max(0, Math.min(to, Math.max(0, (nav.scrollWidth || 0) - w)));
    if (to === sl) return;
    const reduced = doc.defaultView?.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches === true;
    const behavior: ScrollBehavior = reduced ? "instant" : "smooth";
    if (typeof nav.scrollTo === "function") nav.scrollTo({ left: to, behavior });
    else nav.scrollLeft = to;
  }

  /** A section chosen in the bar: the search clears and the section is scrolled to (Desktop's handleSelectSection). */
  function goTo(sid: SectionId): void {
    selected = sid;
    if (search !== "") {
      search = "";
      input.value = "";
      drawBody();
    }
    drawNav();
    body.querySelector<HTMLElement>(`[data-section="${sid}"]`)?.scrollIntoView?.({ block: "start" });
    nav.querySelector<HTMLElement>("[aria-selected=true]")?.focus?.();
  }

  function cellButton(emoji: string, key: string, sectionIndex: number, row: number, col: number, grow: number): HTMLElement {
    const cell = el("div", "emoji-gridcell", "", doc);
    cell.setAttribute("role", "gridcell");
    cell.setAttribute("aria-colindex", String(col + 1));
    const b = el("button", "emoji-cell", emoji, doc);
    b.setAttribute("type", "button");
    b.setAttribute("data-key", key);
    b.setAttribute("aria-label", displayLabel(emoji));
    b.setAttribute("title", `:${completionLabel(emoji)}:`);
    const parent = parentOf(emoji) ?? emoji;
    const toned = hasSkinTones(parent);
    if (toned) b.setAttribute("aria-description", EMOJI_TEXT.longPress);
    b.setAttribute("tabindex", "-1");
    const pick = (keyboard: boolean, mod: boolean): void => {
      // Desktop: an emoji with skin tones and no default tone asks for one first.
      if (toned && tone === null) { openTones(b, parent, displayLabel(emoji)); return; }
      o.onSelect(emoji, o.closeOnSelect || (keyboard && !mod));
    };
    // Enter and Space are handled on keydown (their default, the click, is prevented there).
    b.addEventListener("click", () => pick(false, false));
    b.addEventListener("contextmenu", (e) => {
      if (!toned) return;
      e.preventDefault();
      e.stopPropagation();
      openTones(b, parent, displayLabel(emoji));
    });
    b.addEventListener("focus", () => {
      if (focusedKey === key) return;
      focusedKey = key;
      for (const c of cells) c.button.setAttribute("tabindex", c.button === b ? "0" : "-1");
      const sid = sectionsShown[sectionIndex]?.id;
      if (sid && sid !== "SearchResults" && sid !== "ThisMessage" && sid !== selected) { selected = sid; drawNav(); }
    });
    b.addEventListener("keydown", (e) => {
      const k = e as KeyboardEvent;
      if (k.key === "Enter" || k.key === " ") {
        e.preventDefault();
        pick(true, k.ctrlKey || k.metaKey);
        return;
      }
      const to = moveFrom(cells.findIndex((c) => c.button === b), k);
      if (to === null) return;
      e.preventDefault();
      e.stopPropagation();
      const c = cells[to];
      if (!c || c.button === b) return;
      // Desktop's FunKeyboard: focus without the browser's scrolling, then scrollToState.
      c.button.focus?.({ preventScroll: true });
      scrollToCell(c);
    });
    cell.appendChild(b);
    cells.push({ section: sectionIndex, row, col, grow, button: b });
    return cell;
  }

  /** Section `s` in the scroll content (px), as `box` measures a row. */
  function sectionBox(s: HTMLElement): { start: number; end: number } {
    const r = s.getBoundingClientRect?.();
    if (r && r.height > 0) {
      const start = r.top - (body.getBoundingClientRect?.().top ?? 0) + (body.scrollTop || 0);
      return { start, end: start + r.height };
    }
    const start = s.offsetTop ?? 0;
    return { start, end: start + (s.offsetHeight ?? 0) };
  }

  /**
   * Cell `x`'s row in the scroll content (px): from the layout boxes and the scroll position,
   * else from its offsetTop in the (relative) body.
   */
  function box(x: Cell): { start: number; end: number } {
    const row = x.button.closest<HTMLElement>("[role=row]");
    const r = row?.getBoundingClientRect?.();
    if (r && r.height > 0) {
      const start = r.top - (body.getBoundingClientRect?.().top ?? 0) + (body.scrollTop || 0);
      return { start, end: start + r.height };
    }
    const start = row?.offsetTop ?? 0;
    return { start, end: start + (row?.offsetHeight ?? 0) };
  }

  /**
   * Bring cell `x`'s row into view as Desktop's scrollToState does for every key move
   * (GridKeyboardDelegate L53-58: the virtualizer's scrollToIndex, align "auto", 20 px scroll
   * paddings): past the bottom edge it ends 20 px above it, past the top it starts 20 px below
   * it, else nothing scrolls.
   */
  function scrollToCell(x: Cell): void {
    // Sideways too: below about 418 px of window the grid is wider than the body, which then
    // scrolls sideways (Desktop's panel always fits, so it has no such case): the cell fully in view.
    const w = body.clientWidth || 0;
    const r = x.button.getBoundingClientRect?.();
    if (w > 0 && r && r.width > 0) {
      const sl = body.scrollLeft || 0;
      const left = r.left - (body.getBoundingClientRect?.().left ?? 0) + sl;
      if (left < sl) body.scrollLeft = Math.max(0, left);
      else if (left + r.width > sl + w) body.scrollLeft = left + r.width - w;
    }
    const h = body.clientHeight || 0;
    if (h <= 0) return;
    const top = body.scrollTop || 0;
    const { start, end } = box(x);
    if (end >= top + h - SCROLL_PADDING) body.scrollTop = end - h + SCROLL_PADDING;
    else if (start <= top + SCROLL_PADDING) body.scrollTop = Math.max(0, start - SCROLL_PADDING);
  }

  /** Desktop's GridKeyboardDelegate: the cell index the key moves to, or null. */
  function moveFrom(i: number, k: KeyboardEvent): number | null {
    const c = cells[i];
    if (!c) return null;
    const mod = k.ctrlKey || k.metaKey;
    const find = (f: (x: Cell) => boolean, last = false): number => {
      if (last) { for (let j = cells.length - 1; j >= 0; j--) if (f(cells[j] as Cell)) return j; return -1; }
      return cells.findIndex(f);
    };
    let to = -1;
    switch (k.key) {
      case "ArrowLeft":
        to = i - 1;
        break;
      case "ArrowRight":
        to = i + 1 < cells.length ? i + 1 : -1;
        break;
      case "ArrowUp":
        // The same column one row up, else in the section before (its last row with that column).
        to = find((x) => x.section === c.section && x.col === c.col && x.row === c.row - 1, true);
        if (to < 0 && c.row === 0) to = find((x) => x.section === c.section - 1 && x.col === c.col, true);
        break;
      case "ArrowDown":
        to = find((x) => x.section === c.section && x.col === c.col && x.row === c.row + 1);
        if (to < 0) to = find((x) => x.section === c.section + 1 && x.col === c.col);
        break;
      case "PageUp":
      case "PageDown": {
        // Desktop's onPageUp / onPageDown (GridKeyboardDelegate L158-210) on the layout: rows
        // are measured in pixels in the scroll area (headers count), with Desktop's 25% margin
        // and 20 px scroll paddings (useFunVirtualGrid L455-456).
        const h = body.clientHeight || 0;
        const top = body.scrollTop || 0;
        const margin = h * PAGE_MARGIN;
        const padding = 2 * SCROLL_PADDING;
        const item = box(c);
        if (k.key === "PageUp") {
          // Not near the top: the column's first cell in view; near it: a viewport back.
          const nearTop = item.start <= top + SCROLL_PADDING + margin;
          const prevPage = nearTop ? item.end - h + padding : top + padding;
          to = find((x) => x.grow <= c.grow && x.col === c.col && box(x).end >= prevPage);
        } else {
          const bottom = top + h;
          const nearBottom = item.end >= bottom - SCROLL_PADDING - margin;
          const nextPage = nearBottom ? item.start + h - padding : bottom - padding;
          to = find((x) => x.grow >= c.grow && x.col === c.col && box(x).start <= nextPage, true);
        }
        break;
      }
      case "Home":
        to = mod ? 0 : find((x) => x.section === c.section && x.row === c.row);
        break;
      case "End":
        to = mod ? cells.length - 1 : find((x) => x.section === c.section && x.row === c.row, true);
        break;
      default:
        return null;
    }
    return to >= 0 ? to : i;
  }

  let sectionsShown: { id: SectionId; emojis: string[] }[] = [];
  /** The scroll observer's state (Desktop's history and lastId); a redraw starts it again. */
  let entered = new Map<SectionId, number>();
  let lastSection: SectionId | null = null;
  let tick = 0;

  function drawBody(): void {
    cells = [];
    entered = new Map();
    lastSection = null;
    sectionsShown = sectionsNow();
    const total = sectionsShown.reduce((n, s) => n + s.emojis.length, 0);
    if (total === 0) {
      const none = el("div", "emoji-empty", EMOJI_TEXT.empty + " ", doc);
      none.setAttribute("role", "status");
      const sad = el("span", "", "\u{1F641}", doc);
      sad.setAttribute("aria-hidden", "true");
      none.appendChild(sad);
      body.replaceChildren(none);
      return;
    }
    let rowsBefore = 0;
    const parts = sectionsShown.filter((s) => s.emojis.length > 0).map((s) => {
      const si = sectionsShown.indexOf(s);
      const sec = el("div", "emoji-section", "", doc);
      sec.setAttribute("data-section", s.id);
      const header = el("div", "emoji-section-head", "", doc);
      const title = el("div", "emoji-section-title", EMOJI_TEXT.section[s.id], doc);
      title.id = `${id}-h-${s.id}`;
      header.appendChild(title);
      if (s.id === "SMILIES_AND_PEOPLE") header.appendChild(defaultToneButton());
      const grid = el("div", "emoji-grid", "", doc);
      grid.setAttribute("role", "grid");
      grid.setAttribute("aria-labelledby", title.id);
      grid.setAttribute("aria-colcount", String(PICKER_COLUMNS));
      const rows = Math.ceil(s.emojis.length / PICKER_COLUMNS);
      grid.setAttribute("aria-rowcount", String(rows));
      for (let r = 0; r < rows; r++) {
        const row = el("div", "emoji-row", "", doc);
        row.setAttribute("role", "row");
        row.setAttribute("aria-rowindex", String(r + 1));
        s.emojis.slice(r * PICKER_COLUMNS, (r + 1) * PICKER_COLUMNS).forEach((e, c) => {
          row.appendChild(cellButton(e, `${s.id}:${e}`, si, r, c, rowsBefore + r));
        });
        grid.appendChild(row);
      }
      sec.append(header, grid);
      rowsBefore += rows;
      return sec;
    });
    body.replaceChildren(...parts);
    // The tab stops (Desktop's isTabbable, L552-555): the focused cell if it is still shown, else
    // each section's first cell.
    const keep = cells.find((c) => c.button.getAttribute("data-key") === focusedKey);
    if (keep) keep.button.setAttribute("tabindex", "0");
    else for (const c of cells) if (c.row === 0 && c.col === 0) c.button.setAttribute("tabindex", "0");
  }

  /** The Smileys & People header's button: choose the default skin tone (Desktop's SectionSkinToneHeaderPopover). */
  function defaultToneButton(): HTMLElement {
    const b = el("button", "emoji-tone-button", "", doc);
    b.setAttribute("type", "button");
    b.setAttribute("aria-label", EMOJI_TEXT.changeTone);
    b.setAttribute("aria-haspopup", "dialog");
    const g = el("span", "", "\u22EF", doc);
    g.setAttribute("aria-hidden", "true");
    b.appendChild(g);
    b.addEventListener("click", () => openTones(b, "\u270B", null));
    return b;
  }

  /**
   * The skin tone list for `parent` (FunSkinTonesList): for one emoji (`name`: it is picked in
   * the chosen tone, and that tone becomes the default, Desktop's handleSelectSkinTone) or, with
   * name null, for the default only (shown with ✋, Desktop L790-797).
   */
  function openTones(back: HTMLElement, parent: string, name: string | null): void {
    closeTones(false);
    const pop = el("div", "emoji-tones", "", doc);
    pop.setAttribute("role", "dialog");
    const title = el("div", name === null ? "emoji-tones-title" : "emoji-tones-title vh", name === null ? EMOJI_TEXT.chooseDefault : EMOJI_TEXT.selectToneFor(name), doc);
    title.id = `${id}-tones-title`;
    pop.setAttribute("aria-labelledby", title.id);
    const list = el("div", "emoji-tone-list", "", doc);
    list.setAttribute("role", "listbox");
    list.setAttribute("aria-label", EMOJI_TEXT.toneList);
    list.setAttribute("aria-orientation", "horizontal");
    const items = ([0, 1, 2, 3, 4, 5] as const).map((t) => {
      const it = el("div", "emoji-tone", variantOf(parent, t), doc);
      it.setAttribute("role", "option");
      it.setAttribute("aria-label", EMOJI_TEXT.tones[t]);
      it.setAttribute("aria-selected", "false");
      it.setAttribute("tabindex", t === 0 ? "0" : "-1");
      const choose = (): void => {
        closeTones(name === null);
        o.onSkinTone(t);
        tone = t;
        if (name !== null) o.onSelect(variantOf(parent, t), true);
        else drawBody();
      };
      it.addEventListener("click", (e) => { e.stopPropagation(); choose(); });
      it.addEventListener("keydown", (e) => {
        const k = (e as KeyboardEvent).key;
        const to = k === "ArrowRight" ? (t + 1) % 6 : k === "ArrowLeft" ? (t + 5) % 6 : k === "Home" ? 0 : k === "End" ? 5 : -1;
        if (to >= 0) {
          e.preventDefault();
          items.forEach((x, j) => x.setAttribute("tabindex", j === to ? "0" : "-1"));
          items[to]?.focus?.();
        } else if (k === "Enter" || k === " ") {
          e.preventDefault();
          choose();
        }
      });
      return it;
    });
    list.append(...items);
    pop.append(title, list);
    node.appendChild(pop);
    popover = { node: pop, back };
    items[0]?.focus?.();
  }

  /** Close the skin tone list; `refocus`: focus back on what opened it. */
  function closeTones(refocus: boolean): void {
    const p = popover;
    if (!p) return;
    popover = null;
    p.node.remove();
    if (refocus) {
      // The default tone's list redraws the grid: its button is a new one.
      const now = doc.body.contains(p.back) ? p.back : node.querySelector<HTMLElement>(".emoji-tone-button");
      now?.focus?.();
    }
  }

  input.addEventListener("input", () => {
    search = input.value;
    selected = search.trim() !== "" ? "SearchResults" : recents.length > 0 ? "Recents" : "SMILIES_AND_PEOPLE";
    focusedKey = null;
    drawNav();
    drawBody();
  });
  // The bar follows scrolling as Desktop's FunScroller does (FunScroller.dom.tsx L64-96): an
  // IntersectionObserver on the sections with root margin -20 px (the section gap) top and bottom;
  // a section that enters that view is stamped with the time, one that leaves is dropped, and the
  // bar shows the latest stamped (lodash maxBy: the first of equal stamps). Desktop reports only a
  // change of that section (lastId), so a bar choice stands until another section enters.
  // Measured on each scroll, in the body's scroll content (its offsetTop is not subtracted).
  body.addEventListener("scroll", () => {
    if (search !== "") return;
    const top = body.scrollTop || 0;
    const view = { from: top + SECTION_GAP, to: top + (body.clientHeight || 0) - SECTION_GAP };
    tick += 1;
    for (const s of body.querySelectorAll<HTMLElement>(".emoji-section")) {
      const sid = s.getAttribute("data-section") as SectionId | null;
      if (!sid) continue;
      const { start, end } = sectionBox(s);
      const inView = end >= view.from && start <= view.to;
      if (inView && !entered.has(sid)) entered.set(sid, tick);
      else if (!inView) entered.delete(sid);
    }
    let needle: SectionId | null = null;
    let at = -1;
    for (const [sid, t] of entered) if (t > at) { needle = sid; at = t; }
    if (needle === null || needle === lastSection) return;
    lastSection = needle;
    if (needle !== selected && needle !== "ThisMessage") { selected = needle; drawNav(); }
  });
  // A click outside the open skin tone list closes it (Desktop's modal popover; capture, so a
  // click that opens another one still does).
  node.addEventListener("click", (e) => {
    const p = popover;
    if (p && !p.node.contains(e.target as Node | null)) closeTones(false);
  }, true);
  node.addEventListener("keydown", (e) => {
    if ((e as KeyboardEvent).key !== "Escape") return;
    e.preventDefault();
    e.stopPropagation();
    if (popover) closeTones(true);
    else o.onClose();
  });
  drawNav();
  drawBody();
  return { node, focus: () => input.focus?.() };
}
