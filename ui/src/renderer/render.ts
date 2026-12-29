// SPDX-License-Identifier: AGPL-3.0-only
// DOM builders for untrusted data (messages, conversation rows, QR). Content
// goes through safeText/linkify only; styling is by class names chosen here,
// never derived from content.

import {
  DEFAULT_REACTIONS, LIMITS, validRanges,
  type AttachmentCode, type AttachmentView, type Conversation, type HistoryProgress, type MediaDay, type MediaLoadProgress,
  type MemberView, type Message, type MessageStatus, type QuoteView, type RangeView, type ReactionsView, type RingView, type SendState,
  type StyleKind,
} from "../protocol.js";
import { formatSize } from "../bytes.js";
import { playbackText } from "../playback.js";
import { decodeBlurhash, previewSize } from "./blurhash.js";
import { clampSpan, clampTo, linkButton, linkify, linkMatches, MAX_TEXT_BYTES, safeText } from "./text.js";
import {
  ACTION_TEXT, ATTACH_AGAIN_TEXT, AUDIO_TEXT, DELETED_TEXT, DRAFT_TEXT, EDITED_TEXT, NOT_KEPT_TEXT, PENDING_TEXT, QUEUE_TEXT, QUOTE_ATTACHMENT_TEXT, QUOTE_TEXT,
  EMOJI_TEXT, FORMAT_TEXT, NOTE_TO_SELF_TEXT, REACTION_TEXT, SPOILER_LABEL, TYPING_TEXT, CALL_TEXT_UI, callLineText, groupRingText,
} from "./texts.js";
import type { Draft, DraftSpan } from "./compose.js";
import type { Quality } from "./clean.js";

/** Element with a class and optional trusted (static) text. */
export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K, cls = "", text = "", doc: Document = document,
): HTMLElementTagNameMap[K] {
  const e = doc.createElement(tag);
  if (cls) e.className = cls;
  if (text) e.textContent = text;
  return e;
}

const SVG_NS = "http://www.w3.org/2000/svg";

/** An SVG element with fixed (trusted, static) attributes. */
function svgEl(tag: string, attrs: Record<string, string>, doc: Document): SVGElement {
  const e = doc.createElementNS(SVG_NS, tag) as SVGElement;
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}

/** Sun rays: 8 strokes between radius 7 and 9.5 around (12, 12), rounded to 0.01. */
const SUN_RAYS: readonly (readonly [number, number, number, number])[] = Array.from({ length: 8 }, (_, i) => {
  const a = (i * Math.PI) / 4;
  const r = (n: number): number => Math.round(n * 100) / 100;
  return [r(12 + 7 * Math.cos(a)), r(12 + 7 * Math.sin(a)), r(12 + 9.5 * Math.cos(a)), r(12 + 9.5 * Math.sin(a))] as const;
});

/**
 * A decorative 20 px line icon in currentColor (the button carries the name): "sun"
 * (a circle and eight rays) or "moon" (a crescent). Built element by element.
 */
export function themeIcon(kind: "sun" | "moon", doc: Document = document): SVGElement {
  const svg = svgEl("svg", {
    viewBox: "0 0 24 24", width: "20", height: "20", fill: "none", stroke: "currentColor",
    "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round",
    "aria-hidden": "true", focusable: "false", "data-icon": kind,
  }, doc);
  if (kind === "sun") {
    svg.appendChild(svgEl("circle", { cx: "12", cy: "12", r: "4" }, doc));
    for (const [x1, y1, x2, y2] of SUN_RAYS) {
      svg.appendChild(svgEl("line", { x1: String(x1), y1: String(y1), x2: String(x2), y2: String(y2) }, doc));
    }
  } else {
    svg.appendChild(svgEl("path", { d: "M20.5 13.5A8.5 8.5 0 1 1 10.5 3.5a7.5 7.5 0 0 0 10 10z" }, doc));
  }
  return svg;
}

/**
 * The Pin / Unpin entries' icon (Desktop's menu symbols "pin" / "pin-slash", Android's
 * symbol_pin_24 / symbol_pin_slash_24; this is our own drawing): a line pushpin in currentColor
 * on a 24 px grid, "unpin" crossed by a slash. The CSS sizes it: 16 px in Desktop's menus (row and
 * header, desktop and tablet), 24 px in the phone's popup. Decorative (the label names the entry).
 * Built element by element.
 */
export function pinIcon(kind: "pin" | "unpin", doc: Document = document): SVGElement {
  const svg = svgEl("svg", {
    viewBox: "0 0 24 24", width: "24", height: "24", fill: "none", stroke: "currentColor",
    "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round",
    "aria-hidden": "true", focusable: "false", "data-icon": kind,
  }, doc);
  svg.appendChild(svgEl("path", { d: "M9 3h6l-1 6 3 3v2H7v-2l3-3-1-6zM12 14v7" + (kind === "unpin" ? "M3 3l18 18" : "") }, doc));
  return svg;
}

/**
 * The notification bell's icon, 20 px, currentColor, one path: the bell, plus a slash
 * ("bell-off"), a dot for the person ("bell-name") or two text lines ("bell-message"); kept
 * this simple so they stay apart at 20 px. Built element by element.
 */
export function bellIcon(kind: BellKind, doc: Document = document): SVGElement {
  const svg = svgEl("svg", {
    viewBox: "0 0 24 24", width: "20", height: "20", fill: "none", stroke: "currentColor",
    "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round",
    "aria-hidden": "true", focusable: "false", "data-icon": kind,
  }, doc);
  const bell = "M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0";
  svg.appendChild(svgEl("path", { d: bell + BELL_MARK[kind] }, doc));
  return svg;
}

export type BellKind = "bell" | "bell-off" | "bell-name" | "bell-message";

const BELL_MARK: Record<BellKind, string> = {
  bell: "",
  "bell-off": "M3 3l18 18",
  "bell-name": "M12 9a1.5 1.5 0 1 0 0 3a1.5 1.5 0 1 0 0-3",
  "bell-message": "M10 8.5h4M10 12.5h4",
};

const STATUS_LABEL: Record<MessageStatus, string> = {
  received: "", sent: "Sent", delivered: "Delivered", read: "Read", failed: "Not delivered",
};


/**
 * The send state of conversation `c`: a direct chat always sends; a group as the core
 * says. Fails closed: an unknown conversation, or a group without a state, is "loading".
 */
export function sendStateOf(c: Conversation | undefined): SendState {
  if (!c) return "loading";
  return c.kind === "group" ? (c.sendState ?? "loading") : "ok";
}

/** "Not delivered to N" status of an outgoing group message, as the renderer shows it. */
export interface NotDeliveredView {
  /** The names list is open. */
  open: boolean;
  /** A retry of this message runs: its Retry button is disabled. */
  retrying: boolean;
  /** The group may send (sendState "ok"): only then is Retry shown. */
  canRetry: boolean;
  toggle(): void;
  retry(): void;
}

export function notDeliveredText(n: number): string {
  return `Not delivered to ${n}`;
}

/**
 * The not-delivered status of `m` (only with m.notDelivered > 0): a toggle "Not delivered
 * to N" that opens the names (text only; the rest as a count), and a Retry button while the
 * group may send.
 */
export function renderNotDelivered(m: Message, v: NotDeliveredView, doc: Document = document): HTMLDivElement {
  const n = m.notDelivered ?? 0;
  const names = m.notDeliveredNames ?? [];
  const box = el("div", "not-delivered", "", doc);
  const status = el("button", "link small", notDeliveredText(n), doc);
  status.setAttribute("type", "button");
  status.setAttribute("aria-expanded", v.open ? "true" : "false");
  status.addEventListener("click", () => v.toggle());
  box.append(status);
  if (v.canRetry) {
    const retry = el("button", "secondary small", "Retry", doc);
    retry.setAttribute("type", "button");
    retry.disabled = v.retrying;
    if (v.retrying) retry.setAttribute("aria-busy", "true");
    retry.addEventListener("click", () => { if (!retry.disabled) v.retry(); });
    box.append(retry);
  }
  if (v.open) {
    const list = el("div", "nd-names small", "", doc);
    list.setAttribute("role", "list");
    for (const name of names) {
      const item = el("div", "nd-name", "", doc);
      item.setAttribute("role", "listitem");
      item.setAttribute("dir", "auto");
      item.appendChild(safeText(name, doc));
      list.appendChild(item);
    }
    const rest = n - names.length;
    if (rest > 0) list.appendChild(el("div", "nd-name muted", `and ${rest} more`, doc));
    box.appendChild(list);
  }
  return box;
}

export function formatTime(ts: number, now = Date.now()): string {
  const d = new Date(ts);
  const n = new Date(now);
  if (d.toDateString() === n.toDateString()) {
    return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  }
  return d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
}

/** The "Not sent" controls of a failed outgoing attachment message. */
export interface FailedSendView {
  /**
   * "retry": a copy is kept (Retry and Remove); "waiting": its retry waits behind another
   * upload (Retry disabled, no Remove); "again": no copy (Remove only).
   */
  mode: "retry" | "waiting" | "again";
  /** Fixed text of the error ("" for none). */
  error: string;
  /** Remove was pressed and its answer is pending: Remove is disabled. */
  removing: boolean;
  /**
   * "Photo" or the file name: context for the buttons' accessible names (data, not markup);
   * "" for none (a pending text: the buttons are named by their own text).
   */
  label: string;
  retry(): void;
  remove(): void;
}

function renderFailedSend(v: FailedSendView, doc: Document): HTMLDivElement {
  // Not a live region: a re-render would announce it again; sendNote announces outcomes.
  const box = el("div", "send-failed", "", doc);
  if (v.mode === "again") {
    box.appendChild(el("span", "send-status", ATTACH_AGAIN_TEXT, doc));
  } else {
    box.appendChild(el("span", "send-status", "Not sent", doc));
    const err = v.mode === "waiting" ? "Waiting to send…" : v.error;
    if (err) box.appendChild(el("span", "send-error", err, doc));
  }
  const actions = el("div", "send-actions", "", doc);
  if (v.mode !== "again") {
    const retry = button("Retry", "secondary small", () => { if (!retry.disabled) v.retry(); }, doc);
    if (v.label !== "") retry.setAttribute("aria-label", `Retry sending ${v.label}`);
    retry.disabled = v.mode === "waiting";
    if (retry.disabled) retry.setAttribute("aria-busy", "true");
    actions.appendChild(retry);
  }
  // No Remove while a retry of this message waits or runs (the core refuses it too).
  if (v.mode !== "waiting") {
    const remove = button("Remove", "secondary small", () => {
      if (remove.disabled) return;
      remove.disabled = true; // a second click before the re-render posts nothing
      v.remove();
    }, doc);
    if (v.label !== "") remove.setAttribute("aria-label", `Remove failed message ${v.label}`);
    remove.disabled = v.removing;
    if (v.removing) remove.setAttribute("aria-busy", "true");
    actions.appendChild(remove);
  }
  box.appendChild(actions);
  return box;
}

/**
 * A text the renderer sent that the core has not answered: only what was typed (the text,
 * its mentions as ranges with the members' names, the quote of the reply as the reply bar
 * showed it) and the time it was sent. No core id.
 */
export interface PendingTextView {
  text: string;
  ts: number;
  ranges?: RangeView[] | undefined;
  quote?: QuoteView | undefined;
  /** null while sending; else the failure's fixed text ("Not sent" with Retry and Remove). */
  error: string | null;
  retry(): void;
  remove(): void;
}

/**
 * The bubble of a pending text, built like the stored message will be (renderMessage), with
 * "Sending" in the status's place after the time; failed, the "Not sent" controls instead.
 * `jump`: the quote's jump to its target (as the stored message's).
 */
export function renderPendingText(
  v: PendingTextView, onOpenLink: (url: string) => void, doc: Document = document, jump?: (q: QuoteView) => void,
): HTMLDivElement {
  const m: Message = {
    id: "", convId: "", sender: "", ts: v.ts, body: v.text, outgoing: true,
    status: v.error === null ? "sent" : "failed", attachments: [],
  };
  if (v.ranges && v.ranges.length > 0) m.ranges = v.ranges;
  if (v.quote) m.quote = v.quote;
  const rich: RichHandlers = { revealed: new Set(), reveal: () => {}, jump: jump ?? (() => {}) };
  const wrap = renderMessage(m, onOpenLink, doc, undefined, undefined, undefined, undefined, jump ? rich : undefined);
  wrap.classList.add("pending");
  const bubble = wrap.querySelector<HTMLElement>(".bubble");
  const meta = wrap.querySelector<HTMLElement>(".meta");
  if (meta) meta.textContent = v.error === null ? `${formatTime(v.ts)} · ${PENDING_TEXT.sending}` : formatTime(v.ts);
  if (bubble && v.error !== null) {
    bubble.appendChild(renderFailedSend({
      mode: "retry", error: v.error, removing: false, label: "", retry: v.retry, remove: v.remove,
    }, doc));
  }
  return wrap;
}

/** The sending bubble of the running attachment send, as the open chat shows it. */
export interface SendingView {
  /** "Photo" or the file name (the user's own; shown as text). */
  label: string;
  size: number;
  sent: number;
  total: number;
  /** More files of this chat waiting behind it. */
  waiting: number;
}

/**
 * The bubble of the running send: label, size, a progress bar (indeterminate until the
 * first progress) and Cancel, disabled once everything was sent (cancel acts only
 * during the upload).
 */
export function renderSending(
  v: SendingView, onCancel: () => void, doc: Document = document, onCancelWaiting: () => void = () => {},
): HTMLDivElement {
  const wrap = el("div", "msg out sending", "", doc);
  const bubble = el("div", "bubble", "", doc);
  const name = safeText(v.label, doc);
  name.className = "att-name";
  name.setAttribute("dir", "auto");
  // A surface card like a received tile (same palette, readable on the bubble colour).
  const card = el("div", "tile", "", doc);
  const info = el("div", "att-info", "", doc);
  info.append(name, el("span", "att-meta", `${formatSize(v.size)} · Sending…`, doc));
  const bar = el("progress", "send-progress", "", doc);
  bar.setAttribute("aria-label", "Upload progress");
  // The files of this chat behind it, with "Cancel waiting files" (the running one keeps Cancel).
  const wait = el("div", "send-waiting att-meta", "", doc);
  wait.append(el("span", "send-waiting-text", "", doc),
    button(QUEUE_TEXT.cancelWaiting, "secondary small send-cancel-waiting", onCancelWaiting, doc));
  const actions = el("div", "att-actions", "", doc);
  const cancel = button("Cancel", "secondary send-cancel", () => { if (!cancel.disabled) onCancel(); }, doc);
  cancel.setAttribute("aria-label", `Cancel sending ${v.label}`);
  actions.appendChild(cancel);
  card.append(info, bar, wait, actions);
  bubble.appendChild(card);
  wrap.appendChild(bubble);
  updateSending(wrap, v);
  return wrap;
}

/**
 * The line of `n` files of the open chat waiting behind another chat's upload, with
 * "Cancel waiting files".
 */
export function renderWaiting(n: number, onCancelWaiting: () => void, doc: Document = document): HTMLDivElement {
  const line = el("div", "send-waiting muted small", "", doc);
  line.append(el("span", "", QUEUE_TEXT.waitingLine(n), doc),
    button(QUEUE_TEXT.cancelWaiting, "secondary small send-cancel-waiting", onCancelWaiting, doc));
  return line;
}

/** Bring a bubble of renderSending up to date in place (no re-render, focus stays). */
export function updateSending(node: HTMLElement, v: SendingView): void {
  const bar = node.querySelector("progress");
  if (bar) {
    if (v.total > 0) {
      bar.setAttribute("max", String(v.total));
      bar.setAttribute("value", String(Math.min(v.sent, v.total)));
    } else {
      bar.removeAttribute("value");
      bar.removeAttribute("max");
    }
  }
  const wait = node.querySelector<HTMLElement>(".send-waiting");
  const waitText = node.querySelector<HTMLElement>(".send-waiting-text");
  if (wait && waitText) {
    waitText.textContent = v.waiting > 0 ? QUEUE_TEXT.moreWaiting(v.waiting) : "";
    wait.hidden = v.waiting === 0;
  }
  const cancel = node.querySelector<HTMLButtonElement>(".send-cancel");
  if (cancel) cancel.disabled = v.total > 0 && v.sent >= v.total;
}

/**
 * The Note to Self avatar's notepad (facts 6.16), our own drawing in the line-icon style: a
 * page with a folded corner and three ruled lines, in currentColor (the avatar's white).
 * Decorative: the row and the header carry the name.
 */
export function noteIcon(doc: Document = document): SVGElement {
  const svg = svgEl("svg", {
    viewBox: "0 0 24 24", width: "22", height: "22", fill: "none", stroke: "currentColor",
    "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round",
    "aria-hidden": "true", focusable: "false", "data-icon": "note",
  }, doc);
  svg.appendChild(svgEl("path", { d: "M14.5 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z" }, doc));
  svg.appendChild(svgEl("path", { d: "M14.5 3.5V8H19M8.5 11.5h7M8.5 14.5h7M8.5 17.5h4" }, doc));
  return svg;
}

/** The badge's seal outline (computed once, rounded to 0.01; our own drawing). */
const SEAL_PATH = "M8.0 1.7Q10.66 -0.18 11.7 2.9Q14.96 2.95 13.99 6.05Q16.6 8.0 13.99 9.95Q14.96 13.05 11.7 13.1Q10.66 16.18 8.0 14.3Q5.34 16.18 4.3 13.1Q1.04 13.05 2.01 9.95Q-0.6 8.0 2.01 6.05Q1.04 2.95 4.3 2.9Q5.34 -0.18 8.0 1.7Z";

/**
 * Desktop's official-chat badge after Note to Self's name (`OfficialChatInlineBadge`, facts
 * 6.16): our own drawing of its seal-check, a scalloped seal in the accent colour with a check in the on-accent
 * colour (white, as Desktop). Decorative (Desktop's label is null).
 */
export function officialBadge(doc: Document = document): HTMLSpanElement {
  const badge = el("span", "official", "", doc);
  badge.setAttribute("aria-hidden", "true");
  const svg = svgEl("svg", {
    viewBox: "0 0 16 16", width: "14", height: "14", "aria-hidden": "true", focusable: "false",
    "data-icon": "official",
  }, doc);
  // Ten rounded scallops around (8, 8): quadratic curves between radius 6.3, bulging to 8.6.
  svg.appendChild(svgEl("path", { d: SEAL_PATH, class: "official-seal" }, doc));
  svg.appendChild(svgEl("path", {
    d: "M4.8 8.2l2.1 2.1 4.3-4.5", fill: "none", "stroke-width": "1.8", "stroke-linecap": "round",
    "stroke-linejoin": "round", class: "official-check",
  }, doc));
  badge.appendChild(svg);
  return badge;
}

/** A decorative 20 px paperclip in currentColor (the Attach button carries the name). */
export function attachIcon(doc: Document = document): SVGElement {
  const svg = svgEl("svg", {
    viewBox: "0 0 24 24", width: "20", height: "20", fill: "none", stroke: "currentColor",
    "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round",
    "aria-hidden": "true", focusable: "false", "data-icon": "attach",
  }, doc);
  svg.appendChild(svgEl("path", {
    d: "M21 11.5l-8.6 8.6a5.5 5.5 0 0 1-7.8-7.8l8.6-8.6a3.7 3.7 0 0 1 5.2 5.2l-8.6 8.6a1.8 1.8 0 0 1-2.6-2.6l7.9-7.9",
  }, doc));
  return svg;
}

export interface DraftHandlers {
  remove(id: number): void;
  quality(id: number, q: Quality): void;
}

/** What a draft is called in its buttons' names: "Photo" for a photo, else its name. */
export function draftLabel(d: Draft): string {
  return d.kind.kind === "photo" && d.state !== "blocked" ? DRAFT_TEXT.photo : d.name || DRAFT_TEXT.file;
}

const QUALITY_LABEL: Readonly<Record<Quality, string>> = Object.freeze({ standard: "Standard", high: "High" });

/**
 * One draft of the strip above the composer: a thumbnail (photos and decoded unchanged
 * images; alt="" as the name is in the Remove button) or the name and size, the quality
 * choice for photos, a fixed note (unchanged, blocked or preparing) and Remove. The name is
 * the user's own file name, shown as text only. `data-focus` keys let focus survive a re-render.
 */
export function renderDraft(d: Draft, h: DraftHandlers, doc: Document = document): HTMLDivElement {
  const box = el("div", "draft", "", doc);
  if (d.url !== null) {
    const img = el("img", "draft-thumb", "", doc);
    img.setAttribute("alt", "");
    img.src = d.url;
    box.appendChild(img);
  } else {
    const info = el("div", "draft-info", "", doc);
    const name = safeText(d.name, doc);
    name.className = "att-name";
    name.setAttribute("dir", "auto");
    info.append(name, el("span", "att-meta", formatSize(d.size), doc));
    box.appendChild(info);
  }
  if (d.state === "cleaning") box.appendChild(el("span", "draft-note muted small", DRAFT_TEXT.preparing, doc));
  else if (d.state === "blocked") box.appendChild(el("span", "draft-note err", DRAFT_TEXT.blocked, doc));
  else if (d.kind.kind !== "photo") box.appendChild(el("span", "draft-note muted small", DRAFT_TEXT.unchanged, doc));
  const actions = el("div", "draft-actions", "", doc);
  if (d.kind.kind === "photo" && d.state !== "blocked") {
    const group = el("div", "draft-quality", "", doc);
    group.setAttribute("role", "group");
    group.setAttribute("aria-label", "Photo quality");
    for (const q of ["standard", "high"] as const) {
      const b = button(QUALITY_LABEL[q], "secondary small", () => { if (d.quality !== q) h.quality(d.id, q); }, doc);
      b.setAttribute("aria-pressed", d.quality === q ? "true" : "false");
      b.setAttribute("data-focus", `${d.id}:${q}`);
      group.appendChild(b);
    }
    actions.appendChild(group);
  }
  const remove = button("Remove", "secondary small", () => h.remove(d.id), doc);
  remove.setAttribute("aria-label", `Remove ${draftLabel(d)}`);
  remove.setAttribute("data-focus", `${d.id}:remove`);
  actions.appendChild(remove);
  box.appendChild(actions);
  return box;
}

// ---- mentions, spoilers, quotes ----------------------------------------------

/** How a text with ranges is shown: a message body (links, revealable spoilers) or a quote (neither). */
export interface RichOptions {
  /** Links become buttons opening through this (message bodies); absent: plain text (quotes). */
  onOpenLink?: (url: string) => void;
  /**
   * Spoilers can be revealed (message bodies): the ones in `revealed` (by their order among
   * the spoiler ranges) are shown, and `reveal(i)` is told when one is. Absent: never (quotes,
   * as Desktop).
   */
  spoilers?: { revealed: ReadonlySet<number>; reveal(i: number): void };
}

/** The styles a piece can carry besides a spoiler (core `RangeKind`). */
type TextStyle = "bold" | "italic" | "strikethrough" | "monospace";
/** Innermost first, as Desktop's `MessageTextRenderer` wraps one node (L274-282). */
const TEXT_STYLES: readonly TextStyle[] = ["bold", "italic", "strikethrough", "monospace"];

/**
 * A run of the text as shown: plain text, or "@" + name for a mention; `spoiler` its spoiler
 * index or -1; `styles` the styles covering its start; `link` the index of the link it is
 * part of (or -1) and `url` that link's full URL.
 */
interface Piece {
  shown: string; mention: boolean; spoiler: number; styles: ReadonlySet<TextStyle>; link: number; url: string;
}

/** Width classes of a hidden spoiler: w1..w8, by its shown length (a few characters per step). */
const SPOILER_WIDTHS = 8;

function pieceNodes(p: Piece, o: RichOptions, doc: Document): Node[] {
  if (p.mention) {
    const m = safeText(p.shown, doc);
    m.className = "mention";
    m.setAttribute("dir", "auto");
    return [m];
  }
  return [safeText(p.shown, doc)];
}

/**
 * `pieces` as nodes (styledNodes), each run of pieces of one link inside one link button that
 * opens the link's full URL, so a style never splits or shortens a link (Desktop L292-306).
 */
function linkedNodes(pieces: readonly Piece[], o: RichOptions, doc: Document): Node[] {
  const out: Node[] = [];
  for (let i = 0; i < pieces.length;) {
    const link = pieces[i]!.link;
    let j = i + 1;
    while (j < pieces.length && pieces[j]!.link === link) j++;
    const run = pieces.slice(i, j);
    const nodes = styledNodes(run, new Set(), o, doc);
    if (link >= 0 && o.onOpenLink) out.push(linkButton(run[0]!.url, nodes, o.onOpenLink, doc));
    else out.push(...nodes);
    i = j;
  }
  return out;
}

/** The element of one style (Desktop: `<strong>`, `<em>`, `<s>`, the monospace span). */
function styleElement(style: TextStyle, doc: Document): HTMLElement {
  if (style === "monospace") {
    const span = doc.createElement("span");
    span.className = "mono";
    return span;
  }
  return doc.createElement(style === "bold" ? "strong" : style === "italic" ? "em" : "s");
}

/**
 * `pieces` as nodes, each wrapped in the elements of its styles not already `open`. A style
 * shared by consecutive pieces wraps them once (the longest run opens first; on a tie the
 * outermost of TEXT_STYLES), so a range inside another nests in it as Desktop's node tree does,
 * and one piece with every style is span.mono > s > em > strong.
 */
function styledNodes(pieces: readonly Piece[], open: ReadonlySet<TextStyle>, o: RichOptions, doc: Document): Node[] {
  const out: Node[] = [];
  for (let k = 0; k < pieces.length;) {
    const p = pieces[k]!;
    let best: TextStyle | null = null;
    let bestRun = 0;
    for (let si = TEXT_STYLES.length - 1; si >= 0; si--) {
      const st = TEXT_STYLES[si]!;
      if (open.has(st) || !p.styles.has(st)) continue;
      let run = 1;
      while (k + run < pieces.length && pieces[k + run]!.styles.has(st)) run++;
      if (run > bestRun) {
        best = st;
        bestRun = run;
      }
    }
    if (best === null) {
      out.push(...pieceNodes(p, o, doc));
      k++;
      continue;
    }
    const wrap = styleElement(best, doc);
    wrap.append(...styledNodes(pieces.slice(k, k + bestRun), new Set([...open, best]), o, doc));
    out.push(wrap);
    k += bestRun;
  }
  return out;
}

/**
 * The pieces of `text` under its (validated) ranges, in order. The text is split at the
 * ranges' UTF-16 offsets into the unmodified string (facts 4.7): a mention replaces what it
 * covers with "@" + name, belongs to the spoiler that contains its start (facts 4.8) and
 * carries the styles that cover its start; every other piece lies wholly inside or outside
 * each range. With `links`, the links are found in each text between mentions before any cut,
 * as linkify finds them: in that text as it is shown (clamped to what is left of the budget,
 * combining marks cut), so a link opens exactly what linkify would open, and the scan is
 * linear in what is shown. Their edges cut too. Everything shown shares one MAX_TEXT_BYTES
 * budget and one combining-mark run, as an unsplit text would.
 */
function piecesOf(text: string, ranges: readonly RangeView[], links: boolean): Piece[] {
  const mentions = ranges.filter((r) => r.kind === "mention");
  const spoilers = ranges.filter((r) => r.kind === "spoiler");
  // The links found so far (in order), and the edges of those of the current segment.
  const found: { start: number; end: number; url: string }[] = [];
  let linkCuts: number[] = [];
  let lc = 0;
  let segEnd = -1;
  let li = 0;
  const linkAt = (i: number): number => {
    while (li < found.length && found[li]!.end <= i) li++;
    const l = found[li];
    return l && l.start <= i ? li : -1;
  };
  // Per style its ranges (sorted, apart: validRanges) and the index of the first not yet passed.
  const styled = TEXT_STYLES.map((st) => ({ st, list: ranges.filter((r) => r.kind === st), at: 0 }));
  const cuts = [...new Set(ranges.filter((r) => r.kind !== "mention").flatMap((r) => [r.start, r.start + r.length]))]
    .sort((a, b) => a - b);
  const out: Piece[] = [];
  let budget = MAX_TEXT_BYTES;
  let run = 0;
  let pos = 0;
  let mi = 0;
  let ci = 0;
  let si = 0;
  const spoilerAt = (i: number): number => {
    while (si < spoilers.length && spoilers[si]!.start + spoilers[si]!.length <= i) si++;
    const s = spoilers[si];
    return s && s.start <= i ? si : -1;
  };
  const stylesAt = (i: number): ReadonlySet<TextStyle> => {
    const on = new Set<TextStyle>();
    for (const s of styled) {
      while (s.at < s.list.length && s.list[s.at]!.start + s.list[s.at]!.length <= i) s.at++;
      const r = s.list[s.at];
      if (r && r.start <= i) on.add(s.st);
    }
    return on;
  };
  while (pos < text.length) {
    const m = mentions[mi];
    let end: number;
    let shown: string;
    if (m && m.start === pos) {
      end = m.start + m.length;
      shown = "@" + (m.kind === "mention" ? m.name : "");
      mi++;
    } else {
      if (links && pos >= segEnd) {
        // A new text between mentions: its links, in it as shown from here.
        segEnd = m ? m.start : text.length;
        const offsets: number[] = [];
        const c = clampSpan(text, pos, segEnd, budget, run, offsets);
        const kept = offsets.length - 1;
        const at = (k: number): number => offsets[Math.min(k, kept)]!;
        linkCuts = [];
        lc = 0;
        for (const l of linkMatches(c.text)) {
          const start = at(l.start);
          const end = at(l.start + l.url.length);
          if (end <= start) continue;
          found.push({ start, end, url: l.url });
          linkCuts.push(start, end);
        }
      }
      while (ci < cuts.length && cuts[ci]! <= pos) ci++;
      while (lc < linkCuts.length && linkCuts[lc]! <= pos) lc++;
      end = Math.min(cuts[ci] ?? text.length, linkCuts[lc] ?? text.length, m ? m.start : text.length, text.length);
      shown = text.slice(pos, end);
    }
    const c = clampTo(shown, budget, run);
    run = c.run;
    const isMention = m !== undefined && m.start === pos;
    const link = isMention ? -1 : linkAt(pos);
    out.push({
      shown: c.text, mention: isMention, spoiler: spoilerAt(pos), styles: stylesAt(pos), link, url: found[link]?.url ?? "",
    });
    if (c.cut) break;
    budget -= c.bytes;
    pos = end;
  }
  return out;
}

/**
 * `text` with its mention and style ranges (invalid ones dropped, as the parser does), as
 * DOM nodes; every string goes through safeText. Links are found before any cut, and bold,
 * italic, strikethrough and monospace wrap their pieces inside one link button per link and
 * spoiler part (linkedNodes, styledNodes). A hidden spoiler is an empty span with the cover
 * look (styled text in it too): its text is not in the DOM (so neither in textContent nor in
 * the accessibility tree) until revealed. In a body it is a focusable button-like span
 * ("Spoiler", aria-expanded=false) that reveals on click, Enter or Space; in a quote a
 * labelled image that never reveals.
 */
export function renderRich(text: string, ranges: readonly RangeView[], o: RichOptions, doc: Document = document): Node[] {
  const valid = validRanges(text, ranges);
  if (valid.length === 0) return o.onOpenLink ? linkify(text, o.onOpenLink, doc) : [safeText(text, doc)];
  const pieces = piecesOf(text, valid, o.onOpenLink !== undefined);
  // Links that cross a spoiler's edge, and the spoilers they overlap, are drawn together
  // (tiedNodes). A link wholly inside one spoiler stays a link inside it.
  const spoilerOf = new Map<number, number>();
  const tiedLinks = new Set<number>();
  for (const p of pieces) {
    if (p.link < 0) continue;
    const was = spoilerOf.get(p.link);
    if (was === undefined) spoilerOf.set(p.link, p.spoiler);
    else if (was !== p.spoiler) tiedLinks.add(p.link);
  }
  const tiedSpoilers = new Set<number>();
  for (const p of pieces) if (p.spoiler >= 0 && tiedLinks.has(p.link)) tiedSpoilers.add(p.spoiler);
  const tied = (p: Piece): boolean => tiedLinks.has(p.link) || tiedSpoilers.has(p.spoiler);
  const revealed = (i: number): boolean => o.spoilers?.revealed.has(i) ?? false;
  const nodes: Node[] = [];
  for (let i = 0; i < pieces.length;) {
    const t = tied(pieces[i]!);
    let j = i + 1;
    while (j < pieces.length && tied(pieces[j]!) === t) j++;
    const run = pieces.slice(i, j);
    i = j;
    if (t) nodes.push(tiedNodes(run, o, doc));
    else nodes.push(...spoilerGroups(run, o, doc, true, revealed));
  }
  return nodes;
}

/**
 * `pieces` grouped by spoiler: a group outside any spoiler as linkedNodes (`links`) or
 * styledNodes; a spoiler group as spoilerSpan, revealed when `revealed(index)`.
 */
function spoilerGroups(
  pieces: readonly Piece[], o: RichOptions, doc: Document, links: boolean, revealed: (i: number) => boolean,
  onReveal?: (i: number) => void,
): Node[] {
  const inner = (g: readonly Piece[]): Node[] => links ? linkedNodes(g, o, doc) : styledNodes(g, new Set(), o, doc);
  const nodes: Node[] = [];
  for (let i = 0; i < pieces.length;) {
    const idx = pieces[i]!.spoiler;
    let j = i;
    while (j < pieces.length && pieces[j]!.spoiler === idx) j++;
    const group = pieces.slice(i, j);
    i = j;
    if (idx < 0) nodes.push(...inner(group));
    else nodes.push(spoilerSpan(group, idx, o, doc, inner, revealed(idx), onReveal));
  }
  return nodes;
}

/**
 * Links crossing spoiler edges, with those spoilers (controller ruling, facts 9.1), in a plain
 * span that is redrawn on a reveal. A link is no button while any spoiler it overlaps is
 * hidden (neither the visible part nor the confirm dialog shows the hidden text); as soon as
 * every spoiler it overlaps itself is revealed it is one button holding its (revealed) parts
 * and opening its full URL, whatever other links of the run still wait for.
 */
function tiedNodes(pieces: readonly Piece[], o: RichOptions, doc: Document): HTMLSpanElement {
  const wrap = doc.createElement("span");
  const shown = new Set<number>();
  // Per link, the spoilers it overlaps.
  const spoilersOf = new Map<number, Set<number>>();
  for (const p of pieces) {
    if (p.spoiler >= 0 && o.spoilers?.revealed.has(p.spoiler)) shown.add(p.spoiler);
    if (p.link < 0) continue;
    const set = spoilersOf.get(p.link) ?? new Set<number>();
    if (p.spoiler >= 0) set.add(p.spoiler);
    spoilersOf.set(p.link, set);
  }
  const ready = (link: number): boolean =>
    link >= 0 && o.onOpenLink !== undefined && [...(spoilersOf.get(link) ?? [])].every((i) => shown.has(i));
  // The button of each ready link, as last drawn.
  const buttons = new Map<number, HTMLButtonElement>();
  const onReveal = (i: number): void => {
    // Only a link that overlaps spoiler i can become ready now.
    const waiting = [...spoilersOf].filter(([l, set]) => set.has(i) && !ready(l)).map(([l]) => l);
    shown.add(i);
    const now = waiting.filter(ready);
    if (now.length === 0) return;
    const refocus = wrap.contains(doc.activeElement);
    wrap.replaceChildren(...draw());
    // The focus follows the revealed spoiler into the (first) link that now holds it.
    if (refocus) buttons.get(Math.min(...now))?.focus();
  };
  const draw = (): Node[] => {
    const out: Node[] = [];
    for (let i = 0; i < pieces.length;) {
      const link = pieces[i]!.link;
      let j = i + 1;
      if (ready(link)) {
        // A ready link: none of its spoilers is hidden, so no hidden spoiler is split.
        while (j < pieces.length && pieces[j]!.link === link) j++;
        const button = linkButton(pieces[i]!.url, spoilerGroups(pieces.slice(i, j), o, doc, false, () => true), o.onOpenLink!, doc);
        buttons.set(link, button);
        out.push(button);
      } else {
        // Everything up to the next ready link, its hidden spoilers whole.
        while (j < pieces.length && !ready(pieces[j]!.link)) j++;
        out.push(...spoilerGroups(pieces.slice(i, j), o, doc, false, (k) => shown.has(k), onReveal));
      }
      i = j;
    }
    return out;
  };
  wrap.append(...draw());
  return wrap;
}

/**
 * One spoiler's span: revealed (`spoiler revealed`, `inner(group)` inside), or hidden: an empty
 * span with the cover look that, in a body, reveals on click, Enter or Space (then tells
 * `o.spoilers.reveal` and `onReveal`); in a quote a labelled image that never reveals.
 */
function spoilerSpan(
  group: readonly Piece[], idx: number, o: RichOptions, doc: Document, inner: (g: readonly Piece[]) => Node[],
  revealed: boolean, onReveal?: (i: number) => void,
): HTMLElement {
  const fill = (span: HTMLElement): void => {
    span.className = "spoiler revealed";
    for (const a of ["role", "tabindex", "aria-label", "aria-expanded"]) span.removeAttribute(a);
    span.replaceChildren(...inner(group));
  };
  const span = el("span", "", "", doc);
  if (revealed) {
    fill(span);
    return span;
  }
  const chars = group.reduce((n, p) => n + p.shown.length, 0);
  span.className = `spoiler w${Math.min(SPOILER_WIDTHS, Math.max(1, Math.ceil(chars / 4)))}`;
  span.setAttribute("aria-label", SPOILER_LABEL);
  const sp = o.spoilers;
  if (sp) {
    span.setAttribute("role", "button");
    span.setAttribute("tabindex", "0");
    span.setAttribute("aria-expanded", "false");
    const reveal = (): void => {
      if (span.getAttribute("role") !== "button") return;
      fill(span);
      sp.reveal(idx);
      onReveal?.(idx);
    };
    span.addEventListener("click", reveal);
    span.addEventListener("keydown", (e) => {
      // Only the hidden spoiler itself: once revealed, keys reach what is inside (links).
      if (e.target !== span || span.getAttribute("role") !== "button") return;
      const k = (e as KeyboardEvent).key;
      if (k !== "Enter" && k !== " ") return;
      e.preventDefault();
      reveal();
    });
  } else {
    span.setAttribute("role", "img");
  }
  return span;
}

/** A click on the quote does something: a jump target, or a "not found" toast to show. */
export function quoteActs(q: QuoteView): boolean {
  return q.targetId !== undefined || q.groupMissing === true || q.state !== "normal";
}

/**
 * The quote box of a reply (Desktop's Quote.dom.tsx, facts 4.6): the author (" · " and the
 * group's title, or "Unknown group", for a private reply), the quote's own text with its
 * mentions as "@Name" and spoilers hidden for good, else the attachment's type label or
 * "Donation"; a generic file's name in addition. With `onJump` and something to do
 * (quoteActs) it is a button; otherwise a plain box. Under it, the warning for a missing
 * original. All strings through safeText.
 */
export function renderQuote(q: QuoteView, onJump: (() => void) | undefined, doc: Document = document): HTMLElement[] {
  const clickable = onJump !== undefined && quoteActs(q);
  const box = clickable ? el("button", "quote", "", doc) : el("div", "quote", "", doc);
  if (clickable && onJump) {
    box.setAttribute("type", "button");
    box.addEventListener("click", () => onJump());
  }
  const author = el("span", "quote-author", "", doc);
  author.setAttribute("dir", "auto");
  author.appendChild(safeText(q.authorName, doc));
  if (q.groupMissing === true) author.appendChild(doc.createTextNode(QUOTE_TEXT.separator + QUOTE_TEXT.unknownGroup));
  else if (q.groupName !== undefined) {
    author.append(doc.createTextNode(QUOTE_TEXT.separator), safeText(displayTitle(q.groupName), doc));
  }
  box.appendChild(author);
  const line = (cls: string, nodes: Node[]): void => {
    const e = el("span", cls, "", doc);
    e.setAttribute("dir", "auto");
    e.append(...nodes);
    box.appendChild(e);
  };
  if (q.giftBadge === true) line("quote-text", [doc.createTextNode(QUOTE_TEXT.donation)]);
  else if (q.text !== "") line("quote-text", renderRich(q.text, q.ranges ?? [], {}, doc));
  else if (q.attachment !== undefined && q.attachment !== "file") {
    line("quote-text", [doc.createTextNode(QUOTE_ATTACHMENT_TEXT[q.attachment])]);
  }
  if (q.attachment === "file" && q.fileName !== undefined) line("quote-file", [safeText(q.fileName, doc)]);
  const out: HTMLElement[] = [box];
  if (q.groupMissing === true) out.push(el("div", "quote-warn", QUOTE_TEXT.groupNotFound, doc));
  else if (q.state !== "normal") out.push(el("div", "quote-warn", QUOTE_TEXT.notFound, doc));
  return out;
}

/** What the open chat keeps for one message's spoilers and quote (memory only). */
export interface RichHandlers {
  /** Revealed spoilers of the body, by index (reset when the message is edited). */
  revealed: ReadonlySet<number>;
  reveal(i: number): void;
  /** The quote box was clicked (only called when quoteActs). */
  jump(q: QuoteView): void;
  /** A reaction chip was activated: its position in the chips row (0..2). */
  openReactions?(chip: number): void;
}

// ---- reactions ------------------------------------------------------------------------------

/** A text only for assistive technology (visually hidden), through safeText. */
function hiddenLabel(text: string, doc: Document): HTMLSpanElement {
  const s = el("span", "vh", "", doc);
  s.appendChild(safeText(text, doc));
  return s;
}

/** A chip's accessible name (Message.dom.tsx L494-513): "mine", else one person, else many. */
function chipLabel(c: ReactionsView["chips"][number]): string {
  if (c.mine) return REACTION_TEXT.you(c.emoji);
  if (c.count === 1 && c.name !== undefined) return REACTION_TEXT.single(c.name, c.emoji);
  return REACTION_TEXT.many(c.count, c.emoji);
}

/**
 * The chips row under the bubble (Desktop's `module-message__reactions`, facts 5.9), drawn as
 * the core sent it: every chip, or with `more` the first two and "+{more.count}" in place of
 * the third. Its name is "+N" and the labels of the first three groups it stands for
 * (DIFFERS, facts 5.9: Desktop keeps the third chip's label alone). A chip is a button: its emoji
 * and its count (only above 1) are shown, its name is a visually hidden text (Desktop's
 * aria-label strings) and the visible part is hidden from assistive technology. Ours (`mine`)
 * is highlighted. Click, Enter or Space calls `onOpen` with the chip's position.
 */
export function renderReactions(r: ReactionsView, onOpen: ((chip: number) => void) | undefined, doc: Document = document): HTMLDivElement {
  const row = el("div", "reactions", "", doc);
  const shown = r.more ? r.chips.slice(0, 3) : r.chips;
  shown.forEach((c, i) => {
    const plus = r.more !== undefined && i === 2;
    const mine = plus ? r.more?.mine === true : c.mine;
    const b = el("button", mine ? "reaction mine" : "reaction", "", doc);
    b.setAttribute("type", "button");
    const pill = el("span", "reaction-pill", "", doc);
    pill.setAttribute("aria-hidden", "true");
    if (plus) pill.appendChild(el("span", "reaction-count", "+" + String(r.more?.count ?? 0), doc));
    else {
      const e = el("span", "reaction-emoji", "", doc);
      e.appendChild(safeText(c.emoji, doc));
      pill.appendChild(e);
      if (c.count > 1) pill.appendChild(el("span", "reaction-count", String(c.count), doc));
    }
    b.append(hiddenLabel(plus ? REACTION_TEXT.more(r.more?.count ?? 0, r.chips.slice(2, 5).map(chipLabel)) : chipLabel(c), doc), pill);
    b.addEventListener("click", (ev) => {
      ev.stopPropagation();
      onOpen?.(i);
    });
    b.addEventListener("keydown", (ev) => {
      const k = (ev as KeyboardEvent).key;
      if (k !== "Enter" && k !== " ") return;
      // Handled here once (no click follows), as Desktop keeps Enter from the message.
      ev.preventDefault();
      ev.stopPropagation();
      onOpen?.(i);
    });
    row.appendChild(b);
  });
  return row;
}

/** The reactor list's tabs: "All" (-1), then the chip indices in `tabs` order. */
export function reactorTabs(r: ReactionsView): number[] {
  return [-1, ...r.tabs];
}

export interface ReactorListHandlers {
  /** A tab was chosen (-1: "All", else a chip index), by click or key; focus follows it. */
  select(tab: number): void;
  close(): void;
}

/**
 * The reactor list (Desktop's ReactionViewer, facts 5.10) for the dialog: WAI-ARIA tabs ("All ·
 * N", then one per group in `tabs` order with its emoji and count; roving tabindex; arrows,
 * Home and End move and select), one tab panel with the rows of the selected tab (`by`, or
 * the rows of that group, in the core's order: name and emoji, text only) and a Close button.
 */
export function renderReactorList(r: ReactionsView, tab: number, h: ReactorListHandlers, doc: Document = document): HTMLDivElement {
  const box = el("div", "reactions-box", "", doc);
  const head = el("div", "reactions-head", "", doc);
  const list = el("div", "reactions-tabs", "", doc);
  list.setAttribute("role", "tablist");
  // The dialog carries the name (icu:ReactionViewer__Label), so the tablist has none.
  const keys = reactorTabs(r);
  const at = Math.max(0, keys.indexOf(tab));
  keys.forEach((k, i) => {
    const t = el("button", "reactions-tab", "", doc);
    t.setAttribute("type", "button");
    t.setAttribute("role", "tab");
    t.id = "reactions-tab-" + String(i);
    t.setAttribute("aria-controls", "reactions-panel");
    t.setAttribute("aria-selected", i === at ? "true" : "false");
    t.setAttribute("tabindex", i === at ? "0" : "-1");
    const c = k >= 0 ? r.chips[k] : undefined;
    if (!c) t.textContent = REACTION_TEXT.all(r.by.length);
    else {
      const e = el("span", "reaction-emoji", "", doc);
      e.appendChild(safeText(c.emoji, doc));
      t.append(e, el("span", "reactions-tab-count", String(c.count), doc));
    }
    t.addEventListener("click", (ev) => {
      ev.stopPropagation();
      h.select(k);
    });
    t.addEventListener("keydown", (ev) => {
      const key = (ev as KeyboardEvent).key;
      const n = keys.length;
      const to = key === "ArrowRight" ? (i + 1) % n : key === "ArrowLeft" ? (i - 1 + n) % n
        : key === "Home" ? 0 : key === "End" ? n - 1 : -1;
      if (to < 0) return;
      ev.preventDefault();
      h.select(keys[to] ?? -1);
    });
    list.appendChild(t);
  });
  const close = el("button", "reactions-close", "✕", doc);
  close.setAttribute("type", "button");
  close.setAttribute("aria-label", REACTION_TEXT.close);
  close.addEventListener("click", (ev) => {
    ev.stopPropagation();
    h.close();
  });
  head.append(list, close);
  const panel = el("div", "reactions-panel", "", doc);
  panel.id = "reactions-panel";
  panel.setAttribute("role", "tabpanel");
  panel.setAttribute("tabindex", "0");
  panel.setAttribute("aria-labelledby", "reactions-tab-" + String(at));
  const rows = el("ul", "reactors", "", doc);
  const key = keys[at] ?? -1;
  for (const b of r.by) {
    if (key >= 0 && b.group !== key) continue;
    const li = el("li", "reactor", "", doc);
    const name = el("span", "reactor-name", "", doc);
    name.setAttribute("dir", "auto");
    name.appendChild(safeText(b.name, doc));
    const e = el("span", "reactor-emoji", "", doc);
    e.appendChild(safeText(b.emoji, doc));
    li.append(name, e);
    rows.appendChild(li);
  }
  panel.appendChild(rows);
  box.append(head, panel);
  return box;
}

// ---- message actions (facts 6.2-6.6, 6.9) ---------------------------------------------------

/** What the open chat offers on one message: its menu (absent: no button) and the edit's retry. */
export interface MessageActionsView {
  /** Open the menu; `button` is the control that opened it (focus goes back to it). */
  open?: (button: HTMLElement) => void;
  /** Our failed edit's "Edit failed, click for details" was pressed (absent: the chat may not send). */
  editFailed?: (button: HTMLElement) => void;
  /** Our failed delete's "Delete failed, click for details" was pressed (absent: no retry is possible). */
  deleteFailed?: (button: HTMLElement) => void;
}

/** A menu entry: its fixed label, what it does and an optional icon drawn before the label. */
export interface ActionEntry { label: string; act(): void; icon?: () => SVGElement }

/** The per-message "More actions" button (icu:messageContextMenuButton), a 44 px target. */
export function renderActionsButton(onOpen: (button: HTMLElement) => void, doc: Document = document): HTMLButtonElement {
  const b = el("button", "msg-actions", "\u22EF", doc);
  b.setAttribute("type", "button");
  b.setAttribute("aria-label", ACTION_TEXT.more);
  b.setAttribute("aria-haspopup", "menu");
  b.addEventListener("click", (ev) => {
    ev.stopPropagation();
    onOpen(b);
  });
  return b;
}

/** Up/Down (or Left/Right), Home and End move focus among `items` (wrapping); true when handled. */
function rove(items: readonly HTMLElement[], at: number, k: string, keys: { next: string; prev: string }): boolean {
  const n = items.length;
  const to = k === keys.next ? (at + 1) % n : k === keys.prev ? (at - 1 + n) % n : k === "Home" ? 0 : k === "End" ? n - 1 : -1;
  if (to < 0 || n === 0) return false;
  items[to]?.focus?.();
  return true;
}

/**
 * The action menu's box (Desktop's MessageContextMenu, in its order): one `menuitem` button
 * per entry; Up/Down, Home and End move focus (wrapping). The overlay carries Escape.
 */
export function renderActionMenu(entries: readonly ActionEntry[], doc: Document = document): HTMLDivElement {
  const box = el("div", "action-box", "", doc);
  box.setAttribute("role", "menu");
  box.setAttribute("aria-label", ACTION_TEXT.more);
  const items = entries.map((e) => {
    const b = el("button", "action-item", e.label, doc);
    b.setAttribute("type", "button");
    b.setAttribute("role", "menuitem");
    if (e.icon) {
      const icon = e.icon();
      icon.setAttribute("aria-hidden", "true"); // the label names the entry
      b.prepend(icon);
    }
    b.addEventListener("click", (ev) => {
      ev.stopPropagation();
      e.act();
    });
    return b;
  });
  items.forEach((b, i) => b.addEventListener("keydown", (ev) => {
    if (rove(items, i, (ev as KeyboardEvent).key, { next: "ArrowDown", prev: "ArrowUp" })) ev.preventDefault();
  }));
  box.append(...items);
  return box;
}

/**
 * The reaction picker's box (Desktop's ReactionPicker, facts 6.6): the six defaults in order,
 * and our current emoji after them when it is not one of them (Desktop's "More" slot shows it
 * so it can be removed). Ours is pressed and named "Remove reaction"; the others are named by
 * their emoji. `pick(emoji, remove)`; Left/Right, Home and End move focus.
 */
export function renderReactionPicker(
  current: string | null, pick: (emoji: string, remove: boolean) => void, doc: Document = document,
  more: (() => void) | null = null,
): HTMLDivElement {
  const box = el("div", "react-box", "", doc);
  const shown: string[] = [...DEFAULT_REACTIONS];
  const extra = current !== null && !shown.includes(current);
  const items = [...shown, ...(extra && current !== null ? [current] : [])].map((emoji, i) => {
    const ours = emoji === current;
    const b = el("button", "react-emoji", "", doc);
    b.setAttribute("type", "button");
    // A default emoji is our own constant; ours from the view is content: as text only.
    if (i < shown.length) b.textContent = emoji;
    else b.appendChild(safeText(emoji, doc));
    b.setAttribute("aria-pressed", ours ? "true" : "false");
    if (ours) {
      b.setAttribute("aria-label", ACTION_TEXT.removeReaction);
      b.setAttribute("title", ACTION_TEXT.removeReaction);
    }
    b.addEventListener("click", (ev) => {
      ev.stopPropagation();
      pick(emoji, ours);
    });
    return b;
  });
  // Desktop's "More" (icu:Reactions--more) in the last slot when ours is not shown there: it
  // opens the emoji picker (ReactionPicker.dom.tsx L127-142, facts 6.14).
  if (!extra && more) {
    const b = el("button", "react-more", "", doc);
    b.setAttribute("type", "button");
    b.setAttribute("aria-label", EMOJI_TEXT.more);
    b.setAttribute("title", EMOJI_TEXT.more);
    b.setAttribute("aria-haspopup", "dialog");
    const g = el("span", "", "\u22EF", doc);
    g.setAttribute("aria-hidden", "true");
    b.appendChild(g);
    b.addEventListener("click", (ev) => {
      ev.stopPropagation();
      more();
    });
    items.push(b);
  }
  items.forEach((b, i) => b.addEventListener("keydown", (ev) => {
    if (rove(items, i, (ev as KeyboardEvent).key, { next: "ArrowRight", prev: "ArrowLeft" })) ev.preventDefault();
  }));
  box.append(...items);
  return box;
}

/** What a confirmation shows (Desktop's AxoAlertDialog / AxoConfirmDialog). */
export interface ConfirmView {
  /** The title (null: none, the text names the dialog); `hiddenTitle`: for screen readers only. */
  title: string | null;
  hiddenTitle?: boolean;
  text: string;
  action: string;
  /** The action's look: "danger" (Desktop's destructive variants) or "primary". */
  look: "danger" | "primary";
}

/**
 * A confirmation's box: its title, text, Cancel and the action. Used for the delete for
 * everyone (DeleteMessagesModal with one message, no "Delete for me": not built), a failed
 * edit's "Send again", a failed delete's "Try again" and the discard-draft question.
 */
export function renderConfirm(v: ConfirmView, onCancel: () => void, onAction: () => void, doc: Document = document): HTMLDivElement {
  const box = el("div", "delete-box", "", doc);
  if (v.title !== null) {
    const title = el("h2", v.hiddenTitle ? "delete-title vh" : "delete-title", v.title, doc);
    title.id = "delete-title";
    box.appendChild(title);
  }
  const text = el("p", "delete-text", v.text, doc);
  text.id = "delete-text";
  const row = el("div", "delete-actions", "", doc);
  const cancel = button(ACTION_TEXT.cancel, "secondary", onCancel, doc);
  const act = button(v.action, v.look === "danger" ? "delete-everyone" : "primary confirm-primary", onAction, doc);
  row.append(cancel, act);
  box.append(text, row);
  return box;
}

/** A metadata button of a failed action (Desktop's `module-message__metadata__tapable`). */
function metaButton(label: string, onPress: (button: HTMLElement) => void, doc: Document): HTMLButtonElement {
  const b = el("button", "meta-failed", label, doc);
  b.setAttribute("type", "button");
  b.addEventListener("click", (ev) => {
    ev.stopPropagation();
    onPress(b);
  });
  return b;
}

/** The type of a quoted attachment as the quote box labels it (the core's summary for a received quote). */
function quoteKind(contentType: string): NonNullable<QuoteView["attachment"]> {
  const base = (contentType.split(";")[0] ?? "").trim().toLowerCase();
  if (base === "image/gif") return "gif";
  if (base.startsWith("image/")) return "photo";
  if (base.startsWith("video/")) return "video";
  if (base.startsWith("audio/")) return "audio";
  return "file";
}

/**
 * The quote a reply to `m` will show, for the reply bar (Desktop's Quote in compose mode):
 * `author` ("You", the sender's name or the chat's title), the current body (cut to
 * LIMITS.quoteText, never inside a surrogate pair) with its ranges, else the first
 * attachment's type. Only what the view already showed; the core builds the real quote.
 */
export function replyQuoteOf(m: Message, author: string): QuoteView {
  let text = m.body;
  if (text.length > LIMITS.quoteText) {
    let end = LIMITS.quoteText;
    const c = text.charCodeAt(end - 1);
    if (c >= 0xd800 && c <= 0xdbff) end--;
    text = text.slice(0, end);
  }
  const q: QuoteView = { authorName: author, text, state: "normal" };
  const ranges = validRanges(text, m.ranges ?? []);
  if (ranges.length > 0) q.ranges = ranges;
  const a = m.attachments[0];
  if (a) {
    q.attachment = quoteKind(a.contentType);
    if (q.attachment === "file" && a.fileName !== null && a.fileName !== "") q.fileName = a.fileName.slice(0, 256);
  }
  return q;
}

/** The reply bar above the composer: the quote box (no jump) and a close button (icu:close). */
export function renderReplyBar(q: QuoteView, onClose: () => void, doc: Document = document): HTMLDivElement {
  const bar = el("div", "reply-bar", "", doc);
  const quote = el("div", "reply-quote", "", doc);
  quote.append(...renderQuote(q, undefined, doc));
  const close = button("\u2715", "reply-close", onClose, doc);
  close.setAttribute("aria-label", ACTION_TEXT.close);
  bar.append(quote, close);
  return bar;
}

/** The edit bar above the composer: "Edit message" and a discard button. */
export function renderEditBar(onDiscard: () => void, doc: Document = document): HTMLDivElement {
  const bar = el("div", "edit-bar", "", doc);
  const discard = button("\u2715", "edit-discard", onDiscard, doc);
  discard.setAttribute("aria-label", ACTION_TEXT.discard);
  bar.append(el("span", "edit-title", ACTION_TEXT.editing, doc), discard);
  return bar;
}

/**
 * The `:shortcode` completion's list (Desktop's EmojiCompletion, quill/emoji/completion.dom.tsx
 * L361-417): one option per result, its emoji (presentation) and `:label:`; the composer keeps
 * focus and points at the selected option (aria-activedescendant).
 */
export function renderEmojiCompletion(
  items: readonly { emoji: string; label: string }[], active: number, pick: (i: number) => void, doc: Document = document,
): HTMLUListElement {
  const list = el("ul", "emoji-list", "", doc);
  list.id = "emoji-list";
  list.setAttribute("role", "listbox");
  items.forEach((m, i) => {
    const li = el("li", "emoji-option", "", doc);
    li.id = "emoji-opt-" + String(i);
    li.setAttribute("role", "option");
    li.setAttribute("aria-selected", i === active ? "true" : "false");
    // The emoji and its label are table data (constants), shown as text.
    const glyph = el("span", "emoji-glyph", m.emoji, doc);
    glyph.setAttribute("aria-hidden", "true");
    li.append(glyph, el("span", "emoji-label", `:${m.label}:`, doc));
    li.addEventListener("mousedown", (ev) => ev.preventDefault());
    li.addEventListener("click", () => pick(i));
    list.appendChild(li);
  });
  return list;
}

/**
 * The mention picker (Desktop's completion list, facts 6.3): a listbox of the members' names
 * (text only, no ids: option ids are positions), `active` selected. A press picks (mousedown
 * keeps the composer's focus).
 */
export function renderMentionList(
  items: readonly MemberView[], active: number, pick: (i: number) => void, doc: Document = document,
): HTMLUListElement {
  const list = el("ul", "mention-list", "", doc);
  list.id = "mention-list";
  list.setAttribute("role", "listbox");
  items.forEach((m, i) => {
    const li = el("li", "mention-option", "", doc);
    li.id = "mention-opt-" + String(i);
    li.setAttribute("role", "option");
    li.setAttribute("aria-selected", i === active ? "true" : "false");
    li.setAttribute("dir", "auto");
    li.appendChild(safeText(m.name, doc));
    li.addEventListener("mousedown", (ev) => ev.preventDefault());
    li.addEventListener("click", () => pick(i));
    list.appendChild(li);
  });
  return list;
}

/**
 * One message bubble; the body is isolated with dir="auto". `tile` builds the
 * element for each attachment (shown above the body; no body when it is empty).
 * `failed`: the "Not sent" controls of a failed outgoing attachment message.
 */
export function renderMessage(
  m: Message, onOpenLink: (url: string) => void, doc: Document = document,
  tile?: (a: AttachmentView) => HTMLElement, notDelivered?: NotDeliveredView, failed?: FailedSendView,
  senderName?: string, rich?: RichHandlers, actions?: MessageActionsView,
): HTMLDivElement {
  const wrap = el("div", m.outgoing ? "msg out" : "msg in", "", doc);
  // With actions, the bubble and its "More actions" button share a line (the button on the
  // bubble's inner side); the chips stay under them.
  const line = actions?.open ? el("div", "msg-line", "", doc) : wrap;
  if (line !== wrap) wrap.appendChild(line);
  const place = (bubble: HTMLElement): void => {
    line.appendChild(bubble);
    if (actions?.open) line.appendChild(renderActionsButton(actions.open, doc));
  };
  const deleted = m.deleted === true;
  // A tombstone has no failed-send look or controls: it only says it was deleted.
  const bubble = el("div", m.status === "failed" && !deleted ? "bubble failed" : "bubble", "", doc);
  if (senderName !== undefined && !m.outgoing) {
    // The start of a run in a group: the sender's name (text only), in a text colour of their avatar's bucket (own `s<N>` classes: the `c<N>` ones paint backgrounds).
    const sender = el("div", "sender s" + avatarBucket(m.sender), "", doc);
    sender.setAttribute("dir", "auto");
    sender.appendChild(safeText(senderName, doc));
    bubble.appendChild(sender);
  }
  if (deleted) {
    bubble.appendChild(el("div", "deleted", DELETED_TEXT, doc));
    // Our delete that gave up: Desktop's metadata says so in place of the time, as a button
    // while a retry is possible (canRetryDeleteForEveryone), else as text.
    const meta = el("div", "meta", "", doc);
    if (m.outgoing && m.deleteFailed === true) {
      if (actions?.deleteFailed) meta.appendChild(metaButton(ACTION_TEXT.deleteFailedDetails, actions.deleteFailed, doc));
      else meta.textContent = ACTION_TEXT.deleteFailed;
    } else meta.textContent = formatTime(m.ts);
    bubble.appendChild(meta);
    place(bubble);
    return wrap;
  }
  if (m.quote) {
    const q = m.quote;
    bubble.append(...renderQuote(q, rich ? () => rich.jump(q) : undefined, doc));
  }
  if (tile && m.attachments.length > 0) {
    const atts = el("div", "atts", "", doc);
    for (const a of m.attachments) atts.appendChild(tile(a));
    bubble.appendChild(atts);
  }
  if (m.outgoing && m.notKept !== undefined && m.attachments.length > 0) {
    bubble.appendChild(el("div", "not-kept muted small", NOT_KEPT_TEXT[m.notKept], doc));
  }
  if (m.body !== "" || !tile || m.attachments.length === 0) {
    const body = el("div", "body", "", doc);
    body.setAttribute("dir", "auto");
    const nodes = m.ranges ? renderRich(m.body, m.ranges, {
      onOpenLink, spoilers: rich ?? { revealed: new Set(), reveal: () => {} },
    }, doc) : linkify(m.body, onOpenLink, doc);
    for (const n of nodes) body.appendChild(n);
    bubble.appendChild(body);
  }
  const nd = m.outgoing && (m.notDelivered ?? 0) > 0;
  // "Not delivered to N" replaces a bare "Not delivered" (everybody failed).
  // A failed attachment message, or our failed direct text, says "Not sent" in its own
  // controls instead (the caller passes them only for those).
  const showFailed = failed !== undefined && m.outgoing && m.status === "failed" && !nd;
  const label = (nd && m.status === "failed") || showFailed ? "" : STATUS_LABEL[m.status];
  const parts = [formatTime(m.ts)];
  if (m.edited === true) parts.push(EDITED_TEXT);
  if (m.outgoing && label) parts.push(label);
  // Our edit that gave up: icu:editFailed in place of the time and status (MessageMetadata.dom.tsx).
  const meta = el("div", "meta", "", doc);
  if (m.outgoing && m.editFailed === true) {
    if (actions?.editFailed) meta.appendChild(metaButton(ACTION_TEXT.editFailed, actions.editFailed, doc));
    else meta.textContent = ACTION_TEXT.editFailed;
  } else meta.textContent = parts.join(" · ");
  bubble.appendChild(meta);
  if (nd && notDelivered) bubble.appendChild(renderNotDelivered(m, notDelivered, doc));
  if (showFailed) bubble.appendChild(renderFailedSend(failed, doc));
  place(bubble);
  // Under the bubble; a tombstone returned above and never has reactions.
  if (m.reactions) wrap.appendChild(renderReactions(m.reactions, rich?.openReactions, doc));
  return wrap;
}

/** Colour bucket 0..5 from the (untrusted) id: a hash, never the id itself. */
export function avatarBucket(id: string): number {
  let h = 0;
  for (let i = 0; i < id.length; i++) h = (h * 31 + id.charCodeAt(i)) >>> 0;
  return h % 6;
}

/** Avatar colour class (a background) for the bucket of the id. */
export function avatarClass(id: string): string {
  return "av c" + avatarBucket(id);
}

/** First letter/digit of the title, else "#". */
export function initialOf(title: string): string {
  for (const ch of title) {
    if (/^[\p{L}\p{N}]$/u.test(ch)) return ch.toLocaleUpperCase();
    if (!/^[\s\p{P}\p{S}\p{M}\p{C}]$/u.test(ch)) break;
  }
  return "#";
}

/** Longest title shown (code points; the rest is cut with "…"). */
export const MAX_TITLE_SHOWN = 200;
// Zero-width and other invisible format characters that would hide a title (bidi
// controls are left in: safeText shows them as visible ⟨U+XXXX⟩ labels).
const INVISIBLE = /[\u200B-\u200D\u2060-\u2064\uFEFF\u00AD\u180E\u034F]/gu;
// Characters that show nothing on their own: tag characters (U+E0000–E007F), the
// Hangul fillers (U+3164, U+115F, U+FFA0) and the blank Braille pattern (U+2800). A
// title of only these (and white space) reads as "Unknown"; next to visible text they
// stay (tag characters complete flag emoji such as the Scottish flag).
const BLANK = /[\u{E0000}-\u{E007F}\u3164\u115F\uFFA0\u2800]/gu;

/**
 * A conversation title as shown: invisible characters removed, at most
 * MAX_TITLE_SHOWN code points, "Unknown" when nothing visible is left. The result
 * still goes through safeText (escaping, bidi labels) wherever it is shown.
 */
export function displayTitle(title: string): string {
  const shown = title.replace(INVISIBLE, "");
  if (shown.replace(BLANK, "").trim() === "") return "Unknown";
  const chars = Array.from(shown);
  return chars.length > MAX_TITLE_SHOWN ? chars.slice(0, MAX_TITLE_SHOWN).join("") + "…" : shown;
}

/** The longest wait for the phone's history, as whole minutes still left (at least 1). */
export function waitMinutes(totalMs: number, elapsedMs: number): number {
  return Math.max(1, Math.ceil((totalMs - Math.max(0, elapsedMs)) / 60_000));
}

/** Fixed text per history failure code (null: network or storage, retried later). */
export const HISTORY_FAILED_TEXT: Readonly<Record<NonNullable<HistoryProgress["detail"]> | "none", string>> = {
  no_history: "Your phone sent no history.",
  relink: "Your phone asked to link again.",
  expired: "History is no longer available.",
  unverified: "History could not be verified and was not imported.",
  too_large: "History is too large for this browser.",
  partial: "History was imported only partly: the rest could not be read.",
  none: "History import paused. It continues when you're online again.",
};

/**
 * The status line for history progress `p` (only numbers and fixed text). `elapsedMs`:
 * time since the waiting step arrived (for "up to N min").
 */
export function historyText(p: HistoryProgress, elapsedMs = 0): string {
  switch (p.phase) {
    case "waiting":
      return `Waiting for your phone to send your history… (up to ${waitMinutes(p.total, elapsedMs)} min)`;
    case "downloading":
      return `Downloading history (${formatSize(p.done)})`;
    case "verifying":
      return "Checking history";
    case "importing":
      // The total grows while the archive is read: say so.
      return `Importing messages (${p.done} / ${p.total} so far)`;
    case "done": {
      const notShown = Math.max(0, p.total - p.done);
      const older = p.older ?? 0;
      return `History imported: ${p.done} messages.` + (notShown > 0 ? ` ${notShown} items not shown.` : "") +
        (older > 0 ? ` ${older} older ${older === 1 ? "message" : "messages"} not imported.` : "");
    }
    case "failed":
      return HISTORY_FAILED_TEXT[p.detail ?? "none"];
  }
}

/**
 * The title shown for `c`: Desktop's "Note to Self" for our own conversation (whatever title
 * the core sent), else {@link displayTitle}.
 */
export function conversationTitle(c: Conversation): string {
  return c.noteToSelf === true ? NOTE_TO_SELF_TEXT.title : displayTitle(c.title);
}

/**
 * The kind line under a chat's name in the header: "Group", "Direct chat", or "Official chat"
 * (Note to Self, Desktop's header subtitle). The list row shows none for Note to Self.
 */
export function conversationKind(c: Conversation | undefined): string {
  if (c?.kind === "group") return "Group";
  return c?.noteToSelf === true ? NOTE_TO_SELF_TEXT.official : "Direct chat";
}

/**
 * The avatar of conversation `id`: its coloured initial and, with a picture (`url`, a blob
 * URL the renderer made), a decorative `<img alt="">` over it (CSS covers the circle). The
 * initial stays in the DOM as the fallback. `onBroken(url)` runs if the image fails to decode.
 * `noteToSelf`: Desktop's Note to Self avatar instead, the notepad icon on the coloured circle,
 * never a picture or an initial (facts 6.16).
 */
export function renderAvatar(
  id: string, title: string, url: string | null, onBroken: (url: string) => void, doc: Document = document,
  noteToSelf = false,
): HTMLSpanElement {
  if (noteToSelf) {
    const av = el("span", avatarClass(id) + " nts", "", doc);
    av.setAttribute("aria-hidden", "true");
    av.appendChild(noteIcon(doc));
    return av;
  }
  const av = el("span", avatarClass(id), initialOf(title), doc);
  av.setAttribute("aria-hidden", "true");
  // Only our own blob URLs are ever drawn (the renderer CSP allows nothing else either).
  if (url !== null && url.startsWith("blob:")) {
    const img = el("img", "av-img", "", doc);
    img.setAttribute("alt", "");
    img.setAttribute("draggable", "false");
    img.addEventListener("error", () => onBroken(url));
    img.src = url;
    av.appendChild(img);
  }
  return av;
}

/**
 * A row's time: none for a chat without activity (`lastTs` 0: a pinned placeholder, facts 7.8;
 * Desktop's empty conversation shows no time either).
 */
function rowTime(c: Conversation): string {
  return c.lastTs === 0 ? "" : formatTime(c.lastTs);
}

/**
 * The pinned chats (`pinned` an integer) by their index, then by id (one index twice stays stable),
 * and the rest in the input order (Desktop's `_getLeftPaneLists`, facts 7.8). The input is
 * not changed.
 */
export function splitPinned(convs: readonly Conversation[]): { pinned: Conversation[]; rest: Conversation[] } {
  const pinned: Conversation[] = [];
  const rest: Conversation[] = [];
  // Only an integer index pins (the boundary admits 0..31; defence in depth here).
  for (const c of convs) (Number.isInteger(c.pinned) ? pinned : rest).push(c);
  pinned.sort((a, b) => (a.pinned ?? 0) - (b.pinned ?? 0) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { pinned, rest };
}

/**
 * A chat list section header ("Pinned" / "Chats", facts 7.8): the text as a text node in an
 * inner span, which carries the ellipsis (a flex container's own text cannot).
 */
export function renderListHead(text: string, doc: Document = document): HTMLHeadingElement {
  const h = el("h2", "list-head", "", doc);
  const span = el("span", "list-head-text", "", doc);
  span.appendChild(doc.createTextNode(text));
  h.appendChild(span);
  return h;
}

/** `picture`: the conversation's picture URL, or null (the initial only). */
/**
 * The chat-list row of `c`. `typing`: someone types in it (facts 11.4): Desktop's animation in
 * place of the second line's text (ConversationListItem L136-151), except where that line comes
 * first: a group invite (Desktop's message request line). The core sends no typing for a chat we
 * have not accepted (a direct message request, an unaccepted group, an invite) and drops a
 * blocked sender's or group's typers at once (facts 11.1), so those rows keep their line. Never
 * in Note to Self.
 */
export function renderConversationRow(
  c: Conversation, selected: boolean, onPick: (id: string) => void, doc: Document = document,
  picture: string | null = null, onBroken: (url: string) => void = () => {}, typing = false, ringing = false,
): HTMLButtonElement {
  const b = el("button", selected ? "conv sel" : "conv", "", doc);
  b.setAttribute("type", "button");
  const nts = c.noteToSelf === true;
  const title = conversationTitle(c);
  const av = renderAvatar(c.id, title, picture, onBroken, doc, nts);
  const col = el("span", "col", "", doc);
  const top = el("span", "row", "", doc);
  const name = safeText(title, doc);
  name.className = "name";
  name.setAttribute("dir", "auto");
  if (nts) {
    const nameRow = el("span", "name-row", "", doc);
    nameRow.append(name, officialBadge(doc));
    top.append(nameRow, el("span", "time", rowTime(c), doc));
  } else {
    top.append(name, el("span", "time", rowTime(c), doc));
  }
  col.appendChild(top);
  const badge = c.unread > 0 && !selected;
  // Note to Self: Desktop's second line is the preview, which signal-web does not show, and an
  // empty chat has none (`messageText || isUnread`, facts 6.16): only the unread badge, if any.
  if (!nts || badge) {
    const bottom = el("span", "row", "", doc);
    // A call rings in this chat (facts 12.8): the marker leads the line, before the dots or the kind.
    if (!nts && ringing) bottom.appendChild(renderCallMarker(doc));
    if (!nts && typing && c.sendState !== "pending") bottom.appendChild(renderTypingAnimation("row", doc));
    else if (!nts) bottom.appendChild(el("span", "kind", conversationKind(c), doc));
    if (badge) bottom.appendChild(el("span", "badge", String(Math.min(c.unread, 999)), doc));
    col.appendChild(bottom);
  }
  b.append(av, col);
  b.addEventListener("click", () => onPick(c.id));
  return b;
}

// ---- calls (facts 12.8) ----------------------------------------------------------------------

/** The call glyphs: a handset, a handset hung up (the Decline), a camera; our own drawings. */
export type CallGlyph = "phone" | "phone-down" | "video" | "close";
const HANDSET = "M6.6 3.2l3 3.4-1.9 2.2a12.5 12.5 0 0 0 7.5 7.5l2.2-1.9 3.4 3-1.5 2.3c-.4.6-1.1.9-1.8.8C10.4 19.7 4.3 13.6 3.5 6.5c-.1-.7.2-1.4.8-1.8z";

/**
 * A decorative 20 px call glyph in currentColor (its control or text carries the name).
 * `missed`: the missed variant, the glyph struck through. Built element by element.
 */
export function callIcon(kind: CallGlyph, doc: Document = document, missed = false): SVGElement {
  const svg = svgEl("svg", {
    viewBox: "0 0 24 24", width: "20", height: "20", fill: "none", stroke: "currentColor",
    "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round",
    "aria-hidden": "true", focusable: "false", "data-icon": missed ? kind + "-missed" : kind,
  }, doc);
  if (kind === "video") {
    svg.appendChild(svgEl("rect", { x: "2.5", y: "6.5", width: "13", height: "11", rx: "2.5" }, doc));
    svg.appendChild(svgEl("path", { d: "M15.5 10.5l6-3.5v10l-6-3.5z" }, doc));
  } else if (kind === "phone-down") {
    svg.appendChild(svgEl("path", { d: HANDSET, fill: "currentColor", transform: "rotate(135 12 12)" }, doc));
  } else if (kind === "close") {
    svg.appendChild(svgEl("path", { d: "M6 6l12 12M18 6L6 18" }, doc));
  } else {
    // Struck through, the handset is drawn as an outline so the stroke shows across it.
    svg.appendChild(svgEl("path", { d: HANDSET, fill: missed ? "none" : "currentColor" }, doc));
  }
  if (missed) svg.appendChild(svgEl("path", { d: "M3.5 3.5l17 17" }, doc));
  return svg;
}

/** The chat list's marker of a ringing chat: a handset named "Incoming call" (role img: it has no text). */
export function renderCallMarker(doc: Document = document): HTMLSpanElement {
  const m = el("span", "call-marker", "", doc);
  m.setAttribute("role", "img");
  m.setAttribute("aria-label", CALL_TEXT_UI.marker);
  m.setAttribute("title", CALL_TEXT_UI.marker);
  m.appendChild(callIcon("phone", doc));
  return m;
}

/** The ring the bar shows: the first direct one, else the first group one (Desktop `getRingingCall`). */
export function pickRing(calls: readonly RingView[]): RingView | null {
  return calls.find((r) => r.kind !== "group") ?? calls[0] ?? null;
}

/** The bar's call text: Desktop's "Incoming voice/video call", or its group ring text. */
export function ringText(r: RingView): string {
  if (r.kind === "group") return groupRingText(r);
  return r.kind === "video" ? CALL_TEXT_UI.incomingVideo : CALL_TEXT_UI.incomingVoice;
}

/**
 * The app-wide incoming call bar (plan R14; Desktop `IncomingCallBar.dom.tsx` L311-374): the
 * ringing chat's 48 px avatar, its title over the call text, the muted hint "Answer on your phone"
 * in place of Desktop's accept buttons, and the round red Decline (a phone-down glyph, named and
 * titled "Decline"; on phone its label shows too: the CSS decides, the DOM is the same). Text
 * nodes only; no sound or media element. A polite status region: it takes no focus. A failed
 * Decline is said by the chats screen's own status region (the ring is gone by then). On phone
 * only (the CSS shows it), a close control named "Close" (`onDismiss`, final review M5): it
 * hides Android's heads-up card, as a swipe up does there; the ring goes on.
 */
export function renderCallBar(
  r: RingView, c: Conversation, picture: string | null, onDecline: () => void, doc: Document = document,
  onBroken: (url: string) => void = () => {}, onDismiss: () => void = () => {},
): HTMLDivElement {
  const bar = el("div", "call-bar", "", doc);
  bar.setAttribute("role", "status");
  const inner = el("div", "call-bar-inner", "", doc);
  const title = conversationTitle(c);
  const av = renderAvatar(c.id, title, picture, onBroken, doc, c.noteToSelf === true);
  av.classList.add("call-av");
  const body = el("div", "call-body", "", doc);
  const name = safeText(title, doc);
  name.className = "call-title";
  name.setAttribute("dir", "auto");
  const text = safeText(ringText(r), doc);
  text.className = "call-text";
  text.setAttribute("dir", "auto");
  body.append(name, text);
  const hint = el("span", "call-hint", CALL_TEXT_UI.answerOnPhone, doc);
  const decline = el("button", "call-decline", "", doc);
  decline.setAttribute("type", "button");
  decline.setAttribute("aria-label", CALL_TEXT_UI.decline);
  decline.setAttribute("title", CALL_TEXT_UI.decline);
  const label = el("span", "call-decline-label", CALL_TEXT_UI.decline, doc);
  label.setAttribute("aria-hidden", "true");
  decline.append(callIcon("phone-down", doc), label);
  decline.addEventListener("click", () => onDecline());
  const dismiss = el("button", "call-dismiss", "", doc);
  dismiss.setAttribute("type", "button");
  dismiss.setAttribute("aria-label", CALL_TEXT_UI.close);
  dismiss.setAttribute("title", CALL_TEXT_UI.close);
  dismiss.appendChild(callIcon("close", doc));
  dismiss.addEventListener("click", () => onDismiss());
  inner.append(av, body, hint, decline, dismiss);
  bar.appendChild(inner);
  return bar;
}

/**
 * A call-history line in the timeline (facts 12.8): its glyph (video or handset; struck through
 * when missed or declined), Desktop's text (callLineText) and the time. Text nodes only; it
 * takes no action (no menu, reactions, reply or quote).
 */
export function renderCallLine(m: Message, now: number = Date.now(), doc: Document = document): HTMLDivElement {
  const v = m.call;
  const missed = v !== undefined && (v.status === "missed" || v.status === "declined");
  const line = el("div", missed ? "call-line missed" : "call-line", "", doc);
  const icon = el("span", "call-icon", "", doc);
  icon.appendChild(callIcon(v?.video === true || v?.group === true ? "video" : "phone", doc, missed));
  const text = safeText(v ? callLineText(v) : "", doc);
  text.className = "call-line-text";
  text.setAttribute("dir", "auto");
  line.append(icon, text, el("span", "time", formatTime(m.ts, now), doc));
  return line;
}

/**
 * Desktop's TypingAnimation (TypingAnimation.dom.tsx L21-47, facts 11.4): three dots with
 * spacers, named by `icu:typingAlt` (title and label; role img, as it has no text). `row`: the
 * chat list's opacity-only variant (class `bare`, Desktop's `typing-animation-bare`). Fixed classes only.
 */
export function renderTypingAnimation(variant: "bubble" | "row", doc: Document = document): HTMLDivElement {
  // "bare", Desktop's own name: a "row" class would also match the list row's `.conv .row`.
  const a = el("div", variant === "row" ? "typing-anim bare" : "typing-anim", "", doc);
  a.setAttribute("role", "img");
  a.setAttribute("title", TYPING_TEXT.alt);
  a.setAttribute("aria-label", TYPING_TEXT.alt);
  a.append(el("div", "dot", "", doc), el("div", "spacer", "", doc), el("div", "dot second", "", doc),
    el("div", "spacer", "", doc), el("div", "dot third", "", doc));
  return a;
}

/** Avatars a typing bubble shows before its "+N" (Desktop TypingBubble L19). */
const TYPING_AVATARS = 3;

/**
 * Desktop's TypingBubble (TypingBubble.dom.tsx L206-238, facts 11.4): an incoming message row
 * with, in a group, Desktop's DOM in a row-reverse box: a spacer, past TYPING_AVATARS typers a
 * "+N" with Desktop's count label, then the avatars of the newest TYPING_AVATARS of `senders`
 * in arrival order, each its colour and the initial of its name in `names` (else blank). On
 * screen: the newest leftmost (painted on top), the older ones, "+N" next to the bubble; then
 * the bubble with the animation. Names are text only; ids only choose a fixed colour class.
 * The phone layout (CSS on `data-layout`, no new data) draws Android's instead past
 * TYPING_AVATARS typers (ConversationTypingView.java L105-108): two avatars and a "+(n−2)" in
 * slot 3; so a second count (`phone`) is built, and the oldest shown avatar is `not-phone`.
 */
export function renderTypingBubble(
  kind: "direct" | "group", senders: readonly string[], names: ReadonlyMap<string, string>, doc: Document = document,
): HTMLDivElement {
  const row = el("div", "msg in typing", "", doc);
  if (kind === "group" && senders.length > 0) {
    const avs = el("div", "typing-avs", "", doc);
    avs.appendChild(el("div", "typing-spacer", "", doc));
    const shown = senders.slice(-TYPING_AVATARS);
    const rest = senders.length - shown.length;
    const count = (cls: string, n: number): void => {
      const over = el("span", cls, TYPING_TEXT.plus(n), doc);
      over.setAttribute("role", "img");
      over.setAttribute("aria-label", TYPING_TEXT.overflow(n));
      avs.appendChild(over);
    };
    if (rest > 0) {
      count("av typing-more", rest);
      count("av typing-more phone", rest + 1);
    }
    shown.forEach((s, i) => {
      const name = names.get(s);
      const cls = rest > 0 && i === 0 ? avatarClass(s) + " not-phone" : avatarClass(s);
      const av = el("span", cls, name !== undefined ? initialOf(name) : "", doc);
      av.setAttribute("aria-hidden", "true");
      avs.appendChild(av);
    });
    row.appendChild(avs);
  }
  const bubble = el("div", "bubble", "", doc);
  bubble.appendChild(renderTypingAnimation("bubble", doc));
  row.appendChild(bubble);
  return row;
}

/** Side of the QR drawing area in CSS px (`.qrbox` 264 px minus 2 × 12 px padding). */
export const QR_AREA_PX = 240;

/**
 * Module size in CSS px: the largest whole number of device pixels that fits
 * `n` modules into {@link QR_AREA_PX}. Fractional module sizes let browsers
 * round rows and columns differently (Firefox on Linux drew uneven, partly
 * merged modules), which scanners reject.
 */
export function qrCellPx(n: number, devicePixelRatio: number): number {
  const dpr = Number.isFinite(devicePixelRatio) && devicePixelRatio > 0 ? devicePixelRatio : 1;
  const modules = Math.max(1, n);
  const device = Math.max(1, Math.floor((QR_AREA_PX * dpr) / modules));
  return device / dpr;
}

/** QR module matrix as a grid of <div> cells (no image decoding). */
export function renderQr(modules: boolean[][], doc: Document = document, label = "Linking QR code"): HTMLDivElement {
  const grid = el("div", "qr", "", doc);
  grid.setAttribute("role", "img");
  grid.setAttribute("aria-label", label);
  grid.style.setProperty("--n", String(modules.length));
  grid.style.setProperty("--cell", `${qrCellPx(modules.length, doc.defaultView?.devicePixelRatio ?? 1)}px`);
  for (const row of modules) {
    for (const on of row) grid.appendChild(el("div", on ? "q1" : "q0", "", doc));
  }
  return grid;
}

// ---- attachments -------------------------------------------------------------

/** The image types the renderer decodes; everything else (SVG, HEIC, ...) is Save only. */
export type ImageType = "image/jpeg" | "image/png" | "image/gif" | "image/webp";
const IMAGE_TYPES: ReadonlyMap<string, ImageType> = new Map<string, ImageType>([
  ["image/jpeg", "image/jpeg"], ["image/png", "image/png"], ["image/gif", "image/gif"], ["image/webp", "image/webp"],
]);

/**
 * The allowlisted type for an (untrusted) content type, or null. Parameters and
 * case are ignored; the returned value is our own constant, never the input.
 */
export function imageType(contentType: string): ImageType | null {
  const base = (contentType.split(";")[0] ?? "").trim().toLowerCase();
  return IMAGE_TYPES.get(base) ?? null;
}

/** The vault's kept-media cap (core `KEPT_CAP_BYTES`, 1 GiB), for the cap message. */
const KEPT_CAP_BYTES = 1024 ** 3;

/** Fixed text per attachment error code (the core's text never reaches the UI). */
export const ATTACHMENT_ERROR_TEXT: Readonly<Record<AttachmentCode, string>> = {
  gone: "No longer available",
  notFound: "No longer available",
  network: "Couldn't load, retry",
  damaged: "Damaged attachment",
  tooLarge: "Too large to open here",
  capReached: `Kept media full (${formatSize(KEPT_CAP_BYTES)}). Remove kept media to keep more.`,
  unavailable: "Not available in transferred history",
  // The user's own cancel: the tile simply goes back to its normal state.
  cancelled: "",
};

/** Errors after which showing cannot succeed (no Show button). */
const FINAL: ReadonlySet<AttachmentCode> = new Set<AttachmentCode>(["gone", "notFound", "damaged", "tooLarge", "unavailable"]);

/** What the renderer knows about one attachment tile. */
export interface TileView {
  /** Blob URL of the shown image (null: not shown). */
  url: string | null;
  /** Show was pressed and the bytes have not arrived yet. */
  loading: boolean;
  error: AttachmentCode | null;
  /** Keep was pressed and the copy is not complete yet. */
  keeping?: boolean;
}

export interface TileHandlers {
  show(): void;
  /** The shown image (blob `url`) failed to decode. */
  broken(url: string): void;
  close(): void;
  /** Open the shown image in the full-screen viewer (image click or the "Full screen" button). */
  full(): void;
  save(): void;
  keep(): void;
  unkeep(): void;
  /** Cancel the running open or keep (the tile goes back to normal). */
  cancel(): void;
}

// Decoded previews by hash and size (bounded; a chat re-renders often).
const previews = new Map<string, Uint8ClampedArray | null>();
const MAX_PREVIEWS = 512;

function previewPixels(hash: string, w: number, h: number): Uint8ClampedArray | null {
  const key = `${w}x${h}:${hash}`;
  const hit = previews.get(key);
  if (hit !== undefined) return hit;
  const px = decodeBlurhash(hash, w, h);
  if (previews.size >= MAX_PREVIEWS) previews.clear();
  previews.set(key, px);
  return px;
}

/** Preview aspect ratio (width / height), clamped to 1:4 … 4:1; null when unknown. */
export function previewRatio(w: number, h: number): number | null {
  if (!(w > 0) || !(h > 0) || !Number.isFinite(w) || !Number.isFinite(h)) return null;
  return Math.min(4, Math.max(0.25, w / h));
}

/** The sender's blurhash drawn to a <canvas>; a plain box without a (valid) hash. */
function renderPreview(a: AttachmentView, doc: Document): HTMLElement {
  const [w, h] = previewSize(a.width, a.height);
  const px = a.blurHash === null ? null : previewPixels(a.blurHash, w, h);
  // Only a number we computed reaches the style (a custom property, as renderQr does).
  const ratio = previewRatio(a.width, a.height);
  if (px === null) {
    const box = el("div", "att-box", "", doc);
    box.setAttribute("aria-hidden", "true");
    if (ratio !== null) box.style.setProperty("--ar", ratio.toFixed(4));
    return box;
  }
  const c = el("canvas", "att-preview", "", doc);
  if (ratio !== null) c.style.setProperty("--ar", ratio.toFixed(4));
  c.setAttribute("width", String(w));
  c.setAttribute("height", String(h));
  c.setAttribute("aria-hidden", "true");
  try {
    const ctx = typeof c.getContext === "function" ? c.getContext("2d") : null;
    if (ctx) {
      const img = ctx.createImageData(w, h);
      img.data.set(px);
      ctx.putImageData(img, 0, 0);
    }
  } catch {
    // No 2D context: the canvas stays blank (the box style still shows).
  }
  return c;
}

function button(label: string, cls: string, onClick: () => void, doc: Document): HTMLButtonElement {
  const b = el("button", cls, label, doc);
  b.setAttribute("type", "button");
  b.addEventListener("click", onClick);
  return b;
}

/** The tile's actions every attachment has (TileHandlers' share, also the player's). */
export type TileActions = Pick<TileHandlers, "save" | "keep" | "unkeep" | "cancel">;

/**
 * A tile's text column, shared by the image/file tile and the audio player: the file name
 * (when `name`), one meta line (`meta`, then Loading… / Keeping…; left out when empty), the
 * caption, the error line, and the actions: `lead` first, then Cancel (while loading or
 * keeping), Save, and Keep or "Kept ✓ (remove)".
 */
function tileInfo(a: AttachmentView, v: Pick<TileView, "loading" | "keeping" | "error">, h: TileActions, doc: Document,
  { name, meta, lead = [] }: { name: boolean; meta: string[]; lead?: HTMLElement[] }): HTMLDivElement {
  const info = el("div", "att-info", "", doc);
  if (name && a.fileName !== null) {
    const n = safeText(a.fileName, doc);
    n.className = "att-name";
    n.setAttribute("dir", "auto");
    info.appendChild(n);
  }
  const lines = [...meta];
  if (v.loading) lines.push("Loading…");
  if (v.keeping) lines.push("Keeping…");
  if (lines.length > 0) info.appendChild(el("span", "att-meta", lines.join(" · "), doc));
  if (a.caption !== null) {
    const cap = safeText(a.caption, doc);
    cap.className = "att-caption";
    cap.setAttribute("dir", "auto");
    info.appendChild(cap);
  }
  if (v.error !== null && ATTACHMENT_ERROR_TEXT[v.error] !== "") {
    const err = el("div", "att-error", ATTACHMENT_ERROR_TEXT[v.error], doc);
    err.setAttribute("role", "status");
    info.appendChild(err);
  }
  const actions = el("div", "att-actions", "", doc);
  actions.append(...lead);
  if (v.loading || v.keeping) actions.appendChild(button("Cancel", "secondary att-cancel", h.cancel, doc));
  // Every type can be saved (the shell confirms; no acknowledgement is awaited).
  actions.appendChild(button("Save", "secondary", h.save, doc));
  if (a.kept) actions.appendChild(button("Kept ✓ (remove)", "secondary", h.unkeep, doc));
  else if (!v.keeping) actions.appendChild(button("Keep", "secondary", h.keep, doc));
  info.appendChild(actions);
  return info;
}

/**
 * One attachment: preview (or the shown image), file name, dimensions, size and
 * caption as text, an error line, and the actions. Images (the four decoded types)
 * get Show, or Full screen/Close once shown; every type gets Save.
 */
export function renderAttachmentTile(a: AttachmentView, v: TileView, h: TileHandlers, doc: Document = document): HTMLDivElement {
  const tile = el("div", "tile", "", doc);
  const media = el("div", "att-media", "", doc);
  if (v.url !== null) {
    const img = el("img", "att-img zoom", "", doc);
    img.setAttribute("alt", "Image");
    const url = v.url;
    img.addEventListener("error", () => h.broken(url));
    // Mouse: click the image. Keyboard: the "Full screen" button below.
    img.addEventListener("click", h.full);
    img.src = url;
    media.appendChild(img);
  } else {
    media.appendChild(renderPreview(a, doc));
  }
  const meta: string[] = [];
  if (a.width > 0 && a.height > 0) meta.push(`${a.width}×${a.height}`);
  meta.push(formatSize(a.size));
  const lead: HTMLElement[] = [];
  if (imageType(a.contentType) !== null) {
    if (v.url !== null) {
      lead.push(button("Full screen", "secondary att-full", h.full, doc), button("Close", "secondary", h.close, doc));
    } else if (v.error === null || !FINAL.has(v.error)) {
      // Stays enabled while loading: a dropped request can be asked for again.
      lead.push(button("Show", "secondary", h.show, doc));
    }
  }
  tile.append(media, tileInfo(a, v, h, doc, { name: true, meta, lead }));
  return tile;
}

// ---- audio player --------------------------------------------------------------
// Desktop's MessageAudio (ts/components/conversation/MessageAudio.dom.tsx): play/pause, a
// waveform scrubber (here a range input over the bars), the countdown and the rate button.
// The bars come only from the sender's waveform (R9: nothing is decoded to compute one).

/** Bars of the waveform (`BAR_COUNT`, MessageAudio.dom.tsx L83). */
export const AUDIO_BARS = 47;
/** Bar heights in px (`BAR_NOT_DOWNLOADED_HEIGHT`, `BAR_MIN_HEIGHT`, `BAR_MAX_HEIGHT`, L84-86). */
const BAR_IDLE_PX = 2;
const BAR_MIN_PX = 4;
const BAR_MAX_PX = 20;
/** The seek range's steps (the input's max). */
const SEEK_STEPS = 1000;

/** Desktop's playback rates, in cycle order (PlaybackRateButton.dom.tsx L115). */
export const PLAYBACK_RATES = [1, 1.5, 2, 0.5] as const;

/** The rate after `r` (`nextPlaybackRate`): an unknown rate starts the cycle again at 1's successor. */
export function nextRate(r: number): number {
  const i = (PLAYBACK_RATES as readonly number[]).indexOf(r);
  return PLAYBACK_RATES[(i + 1) % PLAYBACK_RATES.length] ?? 1;
}

/**
 * Desktop's `waveformToPeaks` (ts/hooks/useComputePeaks.dom.ts): `bars` means of
 * `waveform`'s 0..255 values over equal strides, each 0..1 (a stride without a value is 0).
 */
export function waveformBars(waveform: readonly number[], bars: number): number[] {
  const out: number[] = [];
  const stride = waveform.length / bars;
  for (let i = 0; i < bars; i += 1) {
    let mean = 0;
    let count = 0;
    for (let j = Math.round(i * stride); j < Math.min((i + 1) * stride, waveform.length); j += 1) {
      const v = waveform[j] ?? 0;
      mean += Math.min(255, Math.max(0, v)) / 255;
      count += 1;
    }
    out.push(Math.min(1, mean / (count + 1e-23)));
  }
  return out;
}

/** What the renderer knows about one audio attachment's player. */
export interface AudioView {
  /** Blob URL of the bytes (null: not fetched yet). */
  url: string | null;
  /** Play was pressed and the bytes have not arrived yet. */
  loading: boolean;
  playing: boolean;
  /** Seconds played. */
  position: number;
  /** Seconds in all (the sender's, else the element's once known), or null. */
  duration: number | null;
  rate: number;
  error: AttachmentCode | null;
  /** Keep was pressed and the copy is not complete yet (as TileView.keeping). */
  keeping?: boolean;
}

export interface AudioHandlers extends TileActions {
  play(): void;
  pause(): void;
  /** Move to `fraction` (0..1) of the duration. */
  seek(fraction: number): void;
  /** Move by `seconds` (negative: back), within the duration: the seek keys. */
  step(seconds: number): void;
  /** The rate button: the next of PLAYBACK_RATES. */
  rate(): void;
}

/**
 * The seek keys and their steps in seconds (WaveformScrubber.dom.tsx L35-36, L86-93: arrows
 * 1 s, PageUp/PageDown 5 s). The player is always left-to-right, so ArrowRight is forward.
 */
const SEEK_KEYS: Readonly<Record<string, number>> = Object.freeze({
  ArrowUp: 1, ArrowRight: 1, ArrowDown: -1, ArrowLeft: -1, PageUp: 5, PageDown: -5,
});

/** The rate button's text (`icu:MessageAudio--playbackRate*`); CSS adds the "×". */
function rateText(r: number): string {
  return r === 1.5 ? AUDIO_TEXT.rate1p5 : r === 2 ? AUDIO_TEXT.rate2 : r === 0.5 ? AUDIO_TEXT.ratep5 : AUDIO_TEXT.rate1;
}

/** The played fraction 0..1 (0 without a known duration). */
function playedFraction(v: AudioView): number {
  if (v.duration === null || !(v.duration > 0) || !Number.isFinite(v.position)) return 0;
  return Math.min(1, Math.max(0, v.position / v.duration));
}

function playIcon(playing: boolean, doc: Document): SVGElement {
  const svg = svgEl("svg", { viewBox: "0 0 24 24", width: "20", height: "20", "aria-hidden": "true", focusable: "false" }, doc);
  svg.appendChild(svgEl("path", { d: playing ? "M6 5h4v14H6zM14 5h4v14h-4z" : "M8 5v14l11-7z", fill: "currentColor" }, doc));
  return svg;
}

/** The hidden rate button: out of the tab order and the accessibility tree (DIFFERS, facts 10.4). */
function hideRate(rate: HTMLElement): void {
  rate.setAttribute("tabindex", "-1");
  rate.setAttribute("aria-hidden", "true");
}

function unhideRate(rate: HTMLElement): void {
  rate.removeAttribute("tabindex");
  rate.removeAttribute("aria-hidden");
}

/**
 * Repaint the moving parts of a player drawn by renderAudioPlayer, in place (focus and a
 * running drag stay): the play/pause button, the seek position, the played bars, the
 * countdown and the rate. Everything else changes through a new renderAudioPlayer.
 */
export function updateAudioPlayer(node: HTMLElement, a: AttachmentView, v: AudioView): void {
  const doc = node.ownerDocument;
  const play = node.querySelector<HTMLButtonElement>(".audio-play");
  if (play) {
    const label = v.playing ? AUDIO_TEXT.pause : AUDIO_TEXT.play;
    if (play.getAttribute("aria-label") !== label) {
      play.setAttribute("aria-label", label);
      play.setAttribute("data-state", v.playing ? "pause" : "play");
      play.replaceChildren(playIcon(v.playing, doc));
    }
  }
  const f = playedFraction(v);
  const seek = node.querySelector<HTMLInputElement>(".audio-seek");
  if (seek) {
    const value = String(Math.round(f * SEEK_STEPS));
    // Not under a dragging pointer: the thumb stays where the user holds it.
    if (seek.value !== value && !seek.hasAttribute("data-drag")) seek.value = value;
    seek.setAttribute("aria-valuetext", playbackText(v.duration === null ? 0 : f * v.duration));
    seek.disabled = v.url === null || v.duration === null || !(v.duration > 0);
  }
  const bars = [...node.querySelectorAll<HTMLElement>(".audio-bars .bar")];
  if (bars.length > 0) {
    const peaks = waveformBars(a.waveform ?? [], bars.length);
    // Waveform.dom.tsx: a bar is played below the position; the one at it is drawn full height.
    const at = bars.length * f;
    bars.forEach((b, i) => {
      const played = i < at;
      let px = Math.max(v.url === null ? BAR_IDLE_PX : BAR_MIN_PX, BAR_MAX_PX * (peaks[i] ?? 0));
      if (played && i + 1 >= at) px = BAR_MAX_PX;
      b.style.setProperty("--h", `${px.toFixed(1)}px`);
      b.classList.toggle("played", played);
    });
  }
  const time = node.querySelector<HTMLElement>(".audio-time");
  // MessageAudio L341-348: the file size until the bytes are here, or with a duration under
  // 1 s or none; else the countdown (R8: duration - position, the whole length before playing).
  if (time) {
    const d = v.duration;
    time.textContent = v.url === null || d === null || !Number.isFinite(d) || d < 1
      ? formatSize(a.size) : playbackText(Math.max(0, d - v.position));
  }
  const rate = node.querySelector<HTMLButtonElement>(".audio-rate");
  if (rate) {
    rate.textContent = rateText(v.rate);
    // Only while playing (MessageAudio L368-377); scaled to 0 in place as Desktop's, so it
    // stays focusable (focus never drops to <body>) and its slot stays.
    rate.classList.toggle("shown", v.playing);
    // Hidden: no tab stop and not announced, unless it has focus now (then on its blur).
    if (v.playing) unhideRate(rate);
    else if (doc.activeElement !== rate) hideRate(rate);
  }
}

/**
 * The player of an audio attachment, in place of the tile's preview: play/pause, the seek
 * range (over AUDIO_BARS bars when the sender gave a waveform), the countdown and the rate;
 * then the tile's own lines and actions (the file name only for audio that is no voice note).
 */
export function renderAudioPlayer(a: AttachmentView, v: AudioView, h: AudioHandlers, doc: Document = document): HTMLDivElement {
  const tile = el("div", a.voice ? "tile audio voice" : "tile audio", "", doc);
  const row = el("div", "audio-row", "", doc);
  const play = el("button", "audio-play", "", doc);
  play.setAttribute("type", "button");
  // Pause only while playing; anything else is a Play (the first one asks for the bytes).
  play.addEventListener("click", () => {
    if (play.getAttribute("data-state") === "pause") h.pause();
    else h.play();
  });
  const track = el("div", a.waveform ? "audio-track has-bars" : "audio-track", "", doc);
  if (a.waveform) {
    const bars = el("div", "audio-bars", "", doc);
    bars.setAttribute("aria-hidden", "true");
    for (let i = 0; i < AUDIO_BARS; i += 1) bars.appendChild(el("span", "bar", "", doc));
    track.appendChild(bars);
  }
  const seek = el("input", "audio-seek", "", doc);
  seek.setAttribute("type", "range");
  seek.setAttribute("min", "0");
  seek.setAttribute("max", String(SEEK_STEPS));
  seek.setAttribute("step", "1");
  seek.setAttribute("aria-label", AUDIO_TEXT.slider);
  seek.value = "0";
  seek.addEventListener("input", () => {
    const n = Number(seek.value);
    if (Number.isFinite(n)) h.seek(Math.min(1, Math.max(0, n / SEEK_STEPS)));
  });
  seek.addEventListener("keydown", (e) => {
    const by = SEEK_KEYS[(e as KeyboardEvent).key];
    if (by === undefined) return;
    e.preventDefault();
    e.stopPropagation();
    h.step(by);
  });
  // A pointer drag owns the thumb until it ends (updateAudioPlayer leaves seek.value alone).
  seek.addEventListener("pointerdown", () => seek.setAttribute("data-drag", ""));
  for (const end of ["pointerup", "pointercancel", "lostpointercapture", "change"]) {
    seek.addEventListener(end, () => seek.removeAttribute("data-drag"));
  }
  track.appendChild(seek);
  row.append(play, track);
  const meta = el("div", "audio-meta", "", doc);
  const time = el("span", "audio-time", "", doc);
  // As Desktop's countdown (aria-hidden): the slider's aria-valuetext tells the position.
  time.setAttribute("aria-hidden", "true");
  const rate = el("button", "audio-rate", "", doc);
  rate.setAttribute("type", "button");
  rate.addEventListener("click", h.rate);
  // Hidden while it had focus: it leaves the tab order once focus moves on. A blur from the
  // window or frame losing focus keeps it the active element: then it stays as it is.
  rate.addEventListener("blur", () => {
    if (!rate.classList.contains("shown") && rate.ownerDocument.activeElement !== rate) hideRate(rate);
  });
  // Focused (a restore after a re-render, or the window back): never hidden from focus or readers.
  rate.addEventListener("focus", () => unhideRate(rate));
  meta.append(time, rate);
  // The size is in the time slot (Desktop): the meta line only says Loading… / Keeping….
  const info = tileInfo(a, v, h, doc, { name: !a.voice, meta: [] });
  // An error after which opening cannot succeed: no Play.
  if (v.error !== null && FINAL.has(v.error) && v.url === null) play.disabled = true;
  tile.append(row, meta, info);
  updateAudioPlayer(tile, a, v);
  return tile;
}

// ---- media picker --------------------------------------------------------------

/** The media picker's table as the renderer gets it (counts and sizes per day only). */
export interface MediaTable {
  days: MediaDay[];
  remainingCapBytes: number;
  maxDays: number;
}

/** A choice in the media picker: what the readouts show and what Load sends. */
export interface MediaPick {
  /** Days back (1..maxDays): sent as `days`. */
  days: number;
  /** Attachments and bytes of exactly that period. */
  count: number;
  periodBytes: number;
  /** The size limit sent as `maxBytes` (shown by the size readout). */
  maxBytes: number;
  /** The remaining storage cap cut the period's total down. */
  capped: boolean;
  /** The chosen size is below the newest day's total: nothing fits (Load is off). */
  tooSmall: boolean;
}

const SAFE = Number.MAX_SAFE_INTEGER;

/** Cumulative counts and bytes: index d = days 1..d (index 0 = nothing), saturating. */
export function mediaCumulative(t: MediaTable): { count: number[]; bytes: number[] } {
  const count = [0];
  const bytes = [0];
  for (const d of t.days) {
    count.push(Math.min(SAFE, count[count.length - 1]! + d.count));
    bytes.push(Math.min(SAFE, bytes[bytes.length - 1]! + d.bytes));
  }
  return { count, bytes };
}

/** The size slider's maximum: the total for maxDays, at most the remaining cap. */
export function mediaSizeMax(t: MediaTable): number {
  const { bytes } = mediaCumulative(t);
  return Math.min(bytes[t.days.length] ?? 0, t.remainingCapBytes);
}

/** Days moved to `days`: that period's exact total, capped by the remaining cap. */
export function mediaPickDays(t: MediaTable, days: number): MediaPick {
  const { count, bytes } = mediaCumulative(t);
  const d = Math.min(t.days.length, Math.max(1, Math.floor(days) || 1));
  const periodBytes = bytes[d] ?? 0;
  const maxBytes = Math.min(periodBytes, t.remainingCapBytes);
  return { days: d, count: count[d] ?? 0, periodBytes, maxBytes, capped: periodBytes > maxBytes, tooSmall: false };
}

/**
 * Size moved to `size` bytes: the days snap to the furthest day whose cumulative total
 * is at most `size`, and the size shown (and sent) is exactly that total. Below the
 * newest day's total nothing fits: day 1, 0 bytes, `tooSmall`. At or above the
 * remaining cap, when the whole window does not fit in it: the capped pick (the first
 * day whose total exceeds the cap, maxBytes = the cap), as the days slider gives it;
 * but when a day's cumulative total equals the cap exactly, those days fit whole (that
 * day, maxBytes = the cap, not capped).
 */
export function mediaPickSize(t: MediaTable, chosen: number): MediaPick {
  let size = chosen;
  const { count, bytes } = mediaCumulative(t);
  const cap = t.remainingCapBytes;
  if (size >= cap && (bytes[t.days.length] ?? 0) > cap) {
    let c = 1;
    while (c < t.days.length && (bytes[c] ?? 0) <= cap) c++;
    // A day boundary exactly at the cap: the days up to it fit whole (normal pick below).
    if (!(cap > 0 && (bytes[c - 1] ?? 0) === cap)) {
      return { days: c, count: count[c] ?? 0, periodBytes: bytes[c] ?? 0, maxBytes: cap, capped: true, tooSmall: false };
    }
    size = cap;
  }
  let d = 0;
  for (let i = 1; i <= t.days.length; i++) if ((bytes[i] ?? 0) <= size) d = i;
  if (d === 0) {
    return { days: 1, count: count[1] ?? 0, periodBytes: bytes[1] ?? 0, maxBytes: 0, capped: false, tooSmall: true };
  }
  return { days: d, count: count[d] ?? 0, periodBytes: bytes[d] ?? 0, maxBytes: bytes[d] ?? 0, capped: false, tooSmall: false };
}

/**
 * The `maxBytes` that Load sends for `pick`. A pick from the days slider means "these
 * days": it sends the remaining cap, so media that arrived after the table was counted
 * does not push the period's oldest items out of the newest-first selection. A pick from
 * the size slider sends exactly the chosen size.
 */
export function mediaLoadBytes(t: MediaTable, pick: MediaPick, fromDays: boolean): number {
  return fromDays ? t.remainingCapBytes : pick.maxBytes;
}

/** Positions of the size slider (0..SIZE_STEPS, mapped linearly onto 0..mediaSizeMax). */
export const SIZE_STEPS = 1000;

/** Size slider position -> bytes (the last position is exactly `max`). */
export function sizeAt(pos: number, max: number): number {
  const p = Math.min(SIZE_STEPS, Math.max(0, Math.round(pos) || 0));
  return p >= SIZE_STEPS ? max : Math.floor((max * p) / SIZE_STEPS);
}

/** Bytes -> the nearest size slider position. */
export function sizePos(bytes: number, max: number): number {
  return max > 0 ? Math.min(SIZE_STEPS, Math.max(0, Math.round((bytes / max) * SIZE_STEPS))) : 0;
}

const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

/** Fixed media picker texts (numbers only come from the table and the progress). */
export const MEDIA_TEXT = {
  title: "Load media from your history",
  entry: "Media",
  counting: "Counting media…",
  waiting: "Waiting for Signal's time…",
  waitingGaveUp: "Signal's time is not available yet. Try again later.",
  failed: "Media could not be counted. Try again later.",
  empty: "No media to load: recent media is already kept or no longer available.",
  full: ATTACHMENT_ERROR_TEXT.capReached,
  tooSmall: "Too small for the newest day's media.",
  nothingToLoad: "Nothing to load for this choice.",
  loadFailed: "Media could not be loaded. Try again.",
  finished: "The last media load has just finished. Choose again.",
  starting: "Starting…",
  notNow: "Not now",
  load: "Load",
  size: "Size",
  card: "Media from your history is loaded only when you open it. You can keep recent media in your vault now.",
  stop: "Stop",
  stopping: "Stopping…",
  loading: "Loading media…",
  stopped: "Media loading stopped. What was already kept stays.",
  stopFailed: "Media loading could not be stopped. Try again.",
} as const;

/** "Preparing… (n / total)" for the one-time media index backfill (conversations). */
export function mediaBackfillText(done: number, total: number): string {
  return `Preparing… (${done} / ${total})`;
}

/** The note under the sliders: the CDN window. */
export function mediaWindowText(maxDays: number): string {
  return `max ${maxDays} days — older media is no longer available`;
}

/** The note when the remaining storage cap cuts the period's total down. */
export function mediaCapText(remainingBytes: number): string {
  return `Limited by the storage cap (${formatSize(remainingBytes)} of ${formatSize(KEPT_CAP_BYTES)} left)`;
}

/** The days slider's label: "Last N days". */
export function mediaDaysLabel(days: number): string {
  return days === 1 ? "Last day" : `Last ${days} days`;
}

/** The days readout: "N attachments · X" for exactly the period. */
export function mediaPeriodText(p: MediaPick): string {
  return `${plural(p.count, "attachment", "attachments")} · ${formatSize(p.periodBytes)}`;
}

/** "done / total · bytesDone of bytesTotal" of a running media load. */
export function mediaProgressText(p: MediaLoadProgress): string {
  const failed = p.failed > 0 ? ` · ${p.failed} could not be loaded` : "";
  return `Loading media: ${p.done} / ${p.total} · ${formatSize(p.bytesDone)} of ${formatSize(p.bytesTotal)}${failed}`;
}

/** The finished media load: "Kept N attachments. K could not be loaded." */
export function mediaDoneText(kept: number, failed: number): string {
  return `Kept ${plural(kept, "attachment", "attachments")}.` + (failed > 0 ? ` ${failed} could not be loaded.` : "");
}

// ---- the composer's styled mirror (text styles plan R5) ------------------------------------

/** Per measured style: its real look keeps every advance width ("real"), else a stand-in ("neutral"). */
export type StyleLook = Readonly<Record<LookStyle, "real" | "neutral">>;

/** The styles whose real look may change widths (strikethrough and spoiler never do). */
export type LookStyle = "bold" | "italic" | "monospace";
const LOOK_STYLES: readonly LookStyle[] = ["bold", "italic", "monospace"];

/** The mirror's class of each measured style's real look (its `-n` class is the stand-in). */
const LOOK_CLASS = { bold: "draft-bold", italic: "draft-italic", monospace: "draft-mono" } as const;

/** A text the mirror draws with these measured styles' real looks (outermost first). */
export interface LookSample { readonly text: string; readonly styles: readonly LookStyle[] }

/** The text `measureStyleLook` measures for each look alone (wide, narrow, digit and space glyphs). */
export const STYLE_PROBE = "Wjil0Oa mM";

/** Per character: a look may move it by one layout unit (1/64 px) at most. */
const GLYPH_SLACK = 1 / 64;
/** Per line of a sample: within 0.5 px (the caret test allows 1 px). */
const LINE_SLACK = 0.5;

/** Styled text measured per redraw at most (code units); past it those looks are stand-ins. */
export const LOOK_SAMPLE_CAP = 4096;
/** The look-width cache's bounds: entries, and bytes of its keys (2 per UTF-16 code unit). */
export const LOOK_CACHE_ENTRIES = 16384;
export const LOOK_CACHE_BYTES = 2 * 1024 * 1024;

/**
 * Widths kept between redraws for `measureStyleLook`: only the probe's and single characters'
 * (a zero width is a known 0), keyed by class set "|" text. A least-recently-used map bounded by
 * entries and by key bytes, so many distinct characters (CJK) evict the oldest, not all.
 */
export class LookWidths {
  private readonly map = new Map<string, number>();
  private bytes = 0;
  constructor(private readonly maxEntries = LOOK_CACHE_ENTRIES, private readonly maxBytes = LOOK_CACHE_BYTES) {}
  get size(): number { return this.map.size; }
  get keyBytes(): number { return this.bytes; }
  keys(): IterableIterator<string> { return this.map.keys(); }
  get(key: string): number | undefined {
    const v = this.map.get(key);
    if (v !== undefined) { this.map.delete(key); this.map.set(key, v); }
    return v;
  }
  set(key: string, v: number): void {
    if (this.map.delete(key)) this.bytes -= 2 * key.length;
    if (2 * key.length > this.maxBytes) return;
    this.map.set(key, v);
    this.bytes += 2 * key.length;
    while (this.map.size > this.maxEntries || this.bytes > this.maxBytes) {
      const oldest = this.map.keys().next().value as string;
      this.map.delete(oldest);
      this.bytes -= 2 * oldest.length;
    }
  }
  clear(): void { this.map.clear(); this.bytes = 0; }
}

/** One width `measureStyleLook` asks for: `text` (one line) in a span of `classes` (none: the textarea's font). */
export interface LookReq { readonly classes: readonly string[]; readonly text: string }

/**
 * Which styles may use their real look in the mirror. `widths(reqs)` gives the width of each
 * request (one batch: the mirror lays out once). Measured: STYLE_PROBE in each look alone, and
 * each of `samples` (the draft's own styled text, `lookSamples`) in its looks together: every
 * line whole (kerning, ligatures; LINE_SLACK) and each of its characters alone (GLYPH_SLACK, so
 * no sum of differing widths hides a drift; CI's DejaVu Sans Mono probe was within 0.11 px of
 * DejaVu Sans while each glyph differed by up to 5.8 px). A failing sample makes each of its
 * styles neutral; then samples are measured again with the looks still real, until none fails
 * (at most one batch per demotion). Bounded work: samples past LOOK_SAMPLE_CAP code units in
 * all make their styles neutral unmeasured. `cache` keeps the probe's and single characters'
 * widths between calls (never whole lines); the probe's base width is measured first on every
 * call and a change (fonts, zoom) clears it. Fails closed: the probe not laid out (zero width), a
 * non-finite width or a throwing `widths` gives the stand-ins.
 */
export function measureStyleLook(
  widths: (reqs: readonly LookReq[]) => readonly number[], samples: readonly LookSample[] = [], cache: LookWidths = new LookWidths(),
): StyleLook {
  const neutral: StyleLook = { bold: "neutral", italic: "neutral", monospace: "neutral" };
  try {
    const keyOf = (classes: readonly string[], text: string): string => classes.join(" ") + "|" + text;
    const kept = (text: string): boolean => text === STYLE_PROBE || (text.length <= 2 && [...text].length === 1);
    const known = new Map<string, number>(); // this call's widths, lines included
    const measure = (reqs: LookReq[]): void => {
      if (reqs.length === 0) return;
      const got = widths(reqs);
      reqs.forEach((r, i) => {
        const v = got[i];
        const k = keyOf(r.classes, r.text);
        known.set(k, typeof v === "number" ? v : NaN);
        if (typeof v === "number" && Number.isFinite(v) && v >= 0 && kept(r.text)) cache.set(k, v);
      });
    };
    const PROBE_KEY = keyOf([], STYLE_PROBE);
    const before = cache.get(PROBE_KEY);
    measure([{ classes: [], text: STYLE_PROBE }]);
    const base = known.get(PROBE_KEY) as number;
    if (!(Number.isFinite(base) && base > 0)) { cache.clear(); return neutral; }
    if (before !== base) { cache.clear(); cache.set(PROBE_KEY, base); }
    const get = (classes: readonly string[], text: string): number | undefined => {
      const k = keyOf(classes, text);
      return known.get(k) ?? (kept(text) ? cache.get(k) : undefined);
    };
    // The widths `keeps` needs for one text in one class set.
    const needs = (classes: readonly string[], text: string, out: Map<string, LookReq>): void => {
      for (const line of text.split("\n")) {
        if (line === "") continue;
        for (const t of [line, ...new Set(line)]) {
          for (const c of [[], classes]) {
            if (get(c, t) === undefined) out.set(keyOf(c, t), { classes: c, text: t });
          }
        }
      }
    };
    const same = (classes: readonly string[], text: string, slack: number): boolean => {
      const a = get([], text);
      const b = get(classes, text);
      return a !== undefined && b !== undefined && Number.isFinite(a) && Number.isFinite(b) && Math.abs(a - b) <= slack;
    };
    const keeps = (classes: readonly string[], text: string): boolean => {
      for (const line of text.split("\n")) {
        if (line === "") continue;
        if (!same(classes, line, LINE_SLACK)) return false;
        for (const ch of new Set(line)) if (!same(classes, ch, GLYPH_SLACK)) return false;
      }
      return true;
    };
    const real = new Set<LookStyle>(LOOK_STYLES);
    // Past the cap: those samples' styles are stand-ins, unmeasured.
    const measured: LookSample[] = [];
    let units = 0;
    for (const x of samples) {
      units += x.text.length;
      if (units <= LOOK_SAMPLE_CAP) measured.push(x);
      else for (const k of x.styles) real.delete(k);
    }
    const probed = new Set<LookStyle>();
    for (let changed = true; changed;) {
      changed = false;
      const want = new Map<string, LookReq>();
      for (const k of LOOK_STYLES) if (real.has(k) && !probed.has(k)) needs([LOOK_CLASS[k]], STYLE_PROBE, want);
      const live = measured.map((x) => LOOK_STYLES.filter((k) => real.has(k) && x.styles.includes(k)));
      measured.forEach((x, i) => { const on = live[i] as LookStyle[]; if (on.length) needs(on.map((k) => LOOK_CLASS[k]), x.text, want); });
      measure([...want.values()]);
      for (const k of LOOK_STYLES) {
        if (!real.has(k) || probed.has(k)) continue;
        probed.add(k);
        if (!keeps([LOOK_CLASS[k]], STYLE_PROBE)) { real.delete(k); changed = true; }
      }
      if (changed) continue; // measured again with the looks still real
      measured.forEach((x, i) => {
        const on = (live[i] as LookStyle[]).filter((k) => real.has(k));
        // Fewer looks than measured (another sample just failed): measured again next round.
        if (on.length !== (live[i] as LookStyle[]).length) return;
        if (on.length === 0 || keeps(on.map((k) => LOOK_CLASS[k]), x.text)) return;
        for (const k of on) real.delete(k);
        changed = true;
      });
    }
    return { bold: real.has("bold") ? "real" : "neutral", italic: real.has("italic") ? "real" : "neutral",
      monospace: real.has("monospace") ? "real" : "neutral" };
  } catch {
    return neutral;
  }
}

/**
 * The draft's text the mirror draws in bold, italic or monospace, for `measureStyleLook`: split
 * at those styles' edges (composer offsets, clamped and widened to whole surrogate pairs, as
 * `renderDraftMirror` does), each piece with its measured styles (in LOOK_STYLES order); the
 * same piece once.
 */
export function lookSamples(value: string, spans: readonly DraftSpan[]): LookSample[] {
  const edges: { at: number; k: number; d: 1 | -1 }[] = [];
  for (const x of spans) {
    const k = LOOK_STYLES.indexOf(x.style as LookStyle);
    if (k < 0) continue;
    const start = snapIn(value, x.start, true);
    const end = snapIn(value, x.end, false);
    if (start < end) edges.push({ at: start, k, d: 1 }, { at: end, k, d: -1 });
  }
  edges.sort((p, q) => p.at - q.at);
  const open = [0, 0, 0];
  const out: LookSample[] = [];
  const seen = new Set<string>();
  let e = 0;
  while (e < edges.length) {
    const a = (edges[e] as { at: number }).at;
    while (e < edges.length && (edges[e] as { at: number }).at === a) {
      const x = edges[e++] as { k: number; d: number };
      open[x.k] = (open[x.k] as number) + x.d;
    }
    if (e >= edges.length) break;
    const b = (edges[e] as { at: number }).at;
    const styles = LOOK_STYLES.filter((_, i) => (open[i] as number) > 0);
    if (styles.length === 0 || a >= b) continue;
    const text = value.slice(a, b);
    const key = styles.join(" ") + "|" + text;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ text, styles });
  }
  return out;
}

const isHighAt = (s: string, i: number): boolean => { const c = s.charCodeAt(i); return c >= 0xd800 && c <= 0xdbff; };
const isLowAt = (s: string, i: number): boolean => { const c = s.charCodeAt(i); return c >= 0xdc00 && c <= 0xdfff; };
/** `i` clamped to `value` and, inside a surrogate pair, moved before it (`down`) or after it. */
function snapIn(value: string, i: number, down: boolean): number {
  const x = Math.max(0, Math.min(Number.isFinite(i) ? Math.trunc(i) : 0, value.length));
  if (x > 0 && x < value.length && isHighAt(value, x - 1) && isLowAt(value, x)) return down ? x - 1 : x + 1;
  return x;
}

/**
 * The composer's `value` as mirror nodes (drawn behind the transparent textarea): split at every
 * edge of `spans` and `mentions` (composer offsets, clamped, widened to whole surrogate pairs),
 * one text node per piece, inside one span per class it has, outermost first: draft-bold (or
 * draft-bold-n), draft-italic (-n), draft-strike, draft-mono (-n), draft-spoiler, mention. The
 * `-n` stand-ins are used where `look` says "neutral". A trailing "\n" gets a zero-width text
 * node after it so the last line keeps its height. Text nodes and spans with a class only.
 */
export function renderDraftMirror(
  value: string, spans: readonly DraftSpan[], mentions: readonly { start: number; end: number }[], look: StyleLook, doc: Document = document,
): Node[] {
  const snap = <T extends { start: number; end: number }>(x: T): { start: number; end: number } =>
    ({ start: snapIn(value, x.start, true), end: snapIn(value, x.end, false) });
  const marks: { start: number; end: number; cls: number }[] = [];
  const cls: string[] = [
    look.bold === "real" ? "draft-bold" : "draft-bold-n",
    look.italic === "real" ? "draft-italic" : "draft-italic-n",
    "draft-strike",
    look.monospace === "real" ? "draft-mono" : "draft-mono-n",
    "draft-spoiler",
    "mention",
  ];
  const order: Record<DraftSpan["style"], number> = { bold: 0, italic: 1, strikethrough: 2, monospace: 3, spoiler: 4 };
  for (const x of spans) {
    const i = order[x.style];
    if (i === undefined) continue;
    const s = snap(x);
    if (s.start < s.end) marks.push({ ...s, cls: i });
  }
  for (const m of mentions) {
    const s = snap(m);
    if (s.start < s.end) marks.push({ ...s, cls: 5 });
  }
  // One sweep over the sorted edges: a count per class of the marks open at each piece.
  const edges: { at: number; cls: number; d: 1 | -1 }[] = [];
  for (const x of marks) edges.push({ at: x.start, cls: x.cls, d: 1 }, { at: x.end, cls: x.cls, d: -1 });
  edges.sort((p, q) => p.at - q.at);
  const open = new Array<number>(cls.length).fill(0);
  const out: Node[] = [];
  let a = 0;
  let e = 0;
  while (a < value.length) {
    while (e < edges.length && (edges[e] as { at: number }).at <= a) {
      const x = edges[e++] as { cls: number; d: number };
      open[x.cls] = (open[x.cls] as number) + x.d;
    }
    const b = e < edges.length ? Math.min((edges[e] as { at: number }).at, value.length) : value.length;
    let node: Node = doc.createTextNode(value.slice(a, b));
    for (let i = cls.length - 1; i >= 0; i--) {
      if ((open[i] as number) <= 0) continue;
      const span = doc.createElement("span");
      span.className = cls[i] as string;
      span.appendChild(node);
      node = span;
    }
    out.push(node);
    a = b;
  }
  if (value.endsWith("\n")) out.push(doc.createTextNode("\u200b"));
  return out;
}

/** The formatting toolbar's buttons, in Desktop's order (FormatMenu `menu.dom.tsx` L345-387). */
export const TOOLBAR_STYLES: readonly StyleKind[] = Object.freeze(["bold", "italic", "strikethrough", "monospace", "spoiler"]);

/**
 * Desktop's shortcut of each style (`menu.dom.tsx` L109-115, `$mod` = ⌘ on macOS, else Ctrl):
 * its key (the typed letter, matched with `KeyboardEvent.key` case-insensitively, as tinykeys
 * does) and whether Shift is held.
 */
export const STYLE_SHORTCUTS: Readonly<Record<StyleKind, { key: string; shift: boolean }>> = Object.freeze({
  bold: { key: "B", shift: false },
  italic: { key: "I", shift: false },
  strikethrough: { key: "X", shift: true },
  monospace: { key: "E", shift: false },
  spoiler: { key: "B", shift: true },
});

/** A shortcut as Desktop's `formatShortcut` shows it (L40-54): "⌘⇧X" on macOS, else "Ctrl+Shift+X". */
export function formatShortcut(mac: boolean, key: string, shift: boolean): string {
  if (mac) return "\u2318" + (shift ? "\u21e7" : "") + key;
  return FORMAT_TEXT.ctrl + "+" + (shift ? FORMAT_TEXT.shift + "+" : "") + key;
}

/** Each button's visible glyph (aria-hidden; the label names it), drawn in its style by renderer.css. */
const TOOLBAR_GLYPH: Readonly<Record<StyleKind, string>> = { bold: "B", italic: "I", strikethrough: "S", monospace: "M", spoiler: "\u2593" };

/**
 * The composer's formatting toolbar (Desktop's FormatMenu): a `toolbar` of one toggle button per
 * style in TOOLBAR_STYLES, pressed when `active` has it, titled with its guide and shortcut. A
 * pointerdown or mousedown anywhere on it never takes focus (the textarea keeps it and its
 * selection); a click calls `onToggle`. Roving tabindex: one button is a tab stop, ←/→ (Home, End) move between them.
 */
export function renderFormatToolbar(
  active: ReadonlySet<StyleKind>, mac: boolean, onToggle: (s: StyleKind) => void, doc: Document = document,
): HTMLDivElement {
  const bar = el("div", "format-toolbar", "", doc);
  bar.setAttribute("role", "toolbar");
  bar.setAttribute("aria-label", FORMAT_TEXT.toolbar);
  const items = TOOLBAR_STYLES.map((s, i) => {
    const b = el("button", "format-" + s, "", doc);
    b.setAttribute("type", "button");
    b.setAttribute("aria-label", FORMAT_TEXT.label[s]);
    b.setAttribute("aria-pressed", active.has(s) ? "true" : "false");
    const k = STYLE_SHORTCUTS[s];
    b.setAttribute("title", FORMAT_TEXT.guide[s] + " " + formatShortcut(mac, k.key, k.shift));
    b.setAttribute("tabindex", i === 0 ? "0" : "-1");
    const glyph = el("span", "", TOOLBAR_GLYPH[s], doc);
    glyph.setAttribute("aria-hidden", "true");
    b.appendChild(glyph);
    b.addEventListener("click", () => onToggle(s));
    return b;
  });
  items.forEach((b, i) => {
    b.addEventListener("focus", () => items.forEach((x) => x.setAttribute("tabindex", x === b ? "0" : "-1")));
    b.addEventListener("keydown", (ev) => {
      if (rove(items, i, (ev as KeyboardEvent).key, { next: "ArrowRight", prev: "ArrowLeft" })) ev.preventDefault();
    });
  });
  // On the bar, so its padding and gaps take no focus either.
  bar.addEventListener("pointerdown", (ev) => ev.preventDefault());
  bar.addEventListener("mousedown", (ev) => ev.preventDefault());
  bar.append(...items);
  return bar;
}
