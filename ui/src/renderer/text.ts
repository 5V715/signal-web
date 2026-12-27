// SPDX-License-Identifier: AGPL-3.0-only
// Untrusted text -> DOM nodes. The ONLY way message content reaches the DOM:
// text nodes (createTextNode / textContent) inside <span>s and link <button>s.
// No HTML parsing, no attributes derived from content, no <a href>.

import { LIMITS } from "../protocol.js";

/** Rendered text is capped at 64 KiB (UTF-8). */
export const MAX_TEXT_BYTES = 64 * 1024;
/** Combining-mark runs longer than this are cut (Zalgo text). */
export const MAX_COMBINING_RUN = 4;
export const TRUNCATED_MARK = "… [truncated]";

// Bidi embedding/override/isolate controls, LRM/RLM and ALM (U+061C).
const BIDI = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/u;
const BIDI_ALL = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/gu;
const MARK = /^\p{M}$/u;
// A link: http(s) scheme, then anything but whitespace, quotes, angle
// brackets and bidi controls (so a control always ends a link).
const URL_RE = /https?:\/\/[^\s<>"\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]+/giu;
const TRAILING = /[.,;:!?'\])}]+$/u;

function utf8Len(cp: number): number {
  return cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
}

/**
 * Cap at MAX_TEXT_BYTES (never splitting a code point; TRUNCATED_MARK
 * appended) and cut combining-mark runs to MAX_COMBINING_RUN.
 */
export function clampText(s: string): string {
  return clampTo(s, MAX_TEXT_BYTES).text;
}

/**
 * clampText with a byte budget of `max`: the kept text (TRUNCATED_MARK appended when cut),
 * the UTF-8 bytes it used, whether it was cut, and the combining-mark run at its end. For a
 * text rendered in pieces (ranges): pass the previous piece's `run` so marks of adjacent
 * pieces never stack past MAX_COMBINING_RUN on one base.
 */
export function clampTo(s: string, max: number, carry = 0): { text: string; bytes: number; cut: boolean; run: number } {
  let out = "";
  let bytes = 0;
  let run = carry;
  for (const ch of s) {
    if (MARK.test(ch)) {
      run += 1;
      if (run > MAX_COMBINING_RUN) continue;
    } else {
      run = 0;
    }
    const n = utf8Len(ch.codePointAt(0) ?? 0);
    if (bytes + n > max) return { text: out + TRUNCATED_MARK, bytes, cut: true, run: 0 };
    bytes += n;
    out += ch;
  }
  return { text: out, bytes, cut: false, run };
}

function controlLabel(ch: string): string {
  const hex = (ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0");
  return `⟨U+${hex}⟩`;
}

function appendVisible(parent: Node, s: string, doc: Document): void {
  let last = 0;
  for (const m of s.matchAll(BIDI_ALL)) {
    const i = m.index ?? 0;
    if (i > last) parent.appendChild(doc.createTextNode(s.slice(last, i)));
    const span = doc.createElement("span");
    span.className = "ctl";
    span.textContent = controlLabel(m[0]);
    parent.appendChild(span);
    last = i + m[0].length;
  }
  if (last < s.length) parent.appendChild(doc.createTextNode(s.slice(last)));
}

/**
 * A <span> showing `s` as plain text: clamped (see clampText), bidi controls
 * replaced by visible ⟨U+XXXX⟩ spans.
 */
export function safeText(s: string, doc: Document = document): HTMLSpanElement {
  const span = doc.createElement("span");
  const text = clampText(s);
  if (BIDI.test(text)) appendVisible(span, text, doc);
  else span.textContent = text;
  return span;
}

/** The links linkify finds in `s`: each http(s) URL's UTF-16 `start` and the URL itself. */
export function linkMatches(s: string): { start: number; url: string }[] {
  const out: { start: number; url: string }[] = [];
  for (const m of s.matchAll(URL_RE)) {
    const url = m[0].replace(TRAILING, "");
    if (url.length <= "https://".length || url.length > LIMITS.url) continue;
    out.push({ start: m.index ?? 0, url });
  }
  return out;
}

/** A link button showing `content` (nodes built by safeText) that opens `url`. */
export function linkButton(url: string, content: readonly Node[], onOpen: (url: string) => void, doc: Document = document): HTMLButtonElement {
  const b = doc.createElement("button");
  b.setAttribute("type", "button");
  b.className = "link";
  b.append(...content);
  b.addEventListener("click", () => onOpen(url));
  return b;
}

/**
 * Split `s` into text spans and link buttons. A link is a <button
 * type="button"> labelled with the URL; clicking calls `onOpen(url)` (the
 * shell then asks for confirmation). Only http(s) URLs become buttons.
 */
export function linkify(s: string, onOpen: (url: string) => void, doc: Document = document): Node[] {
  const text = clampText(s);
  const nodes: Node[] = [];
  let last = 0;
  for (const { start, url } of linkMatches(text)) {
    if (start > last) nodes.push(safeText(text.slice(last, start), doc));
    nodes.push(linkButton(url, [safeText(url, doc)], onOpen, doc));
    last = start + url.length;
  }
  if (last < text.length || nodes.length === 0) nodes.push(safeText(text.slice(last), doc));
  return nodes;
}
