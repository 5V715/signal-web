// SPDX-License-Identifier: AGPL-3.0-only
// DOM builders for untrusted data (messages, conversation rows, QR). Content
// goes through safeText/linkify only; styling is by class names chosen here,
// never derived from content.

import type { Conversation, Message, MessageStatus } from "../protocol.js";
import { linkify, safeText } from "./text.js";

/** Element with a class and optional trusted (static) text. */
export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K, cls = "", text = "", doc: Document = document,
): HTMLElementTagNameMap[K] {
  const e = doc.createElement(tag);
  if (cls) e.className = cls;
  if (text) e.textContent = text;
  return e;
}

const STATUS_LABEL: Record<MessageStatus, string> = {
  received: "", sent: "Sent", delivered: "Delivered", read: "Read", failed: "Not delivered",
};

export function formatTime(ts: number, now = Date.now()): string {
  const d = new Date(ts);
  const n = new Date(now);
  if (d.toDateString() === n.toDateString()) {
    return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  }
  return d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
}

/** One message bubble; the body is isolated with dir="auto". */
export function renderMessage(m: Message, onOpenLink: (url: string) => void, doc: Document = document): HTMLDivElement {
  const wrap = el("div", m.outgoing ? "msg out" : "msg in", "", doc);
  const bubble = el("div", m.status === "failed" ? "bubble failed" : "bubble", "", doc);
  const body = el("div", "body", "", doc);
  body.setAttribute("dir", "auto");
  for (const n of linkify(m.body, onOpenLink, doc)) body.appendChild(n);
  const label = STATUS_LABEL[m.status];
  const meta = el("div", "meta", formatTime(m.ts) + (m.outgoing && label ? " · " + label : ""), doc);
  bubble.append(body, meta);
  wrap.appendChild(bubble);
  return wrap;
}

/** Avatar colour class from the (untrusted) id: a hash, never the id itself. */
export function avatarClass(id: string): string {
  let h = 0;
  for (let i = 0; i < id.length; i++) h = (h * 31 + id.charCodeAt(i)) >>> 0;
  return "av c" + (h % 6);
}

/** First letter/digit of the title, else "#". */
export function initialOf(title: string): string {
  for (const ch of title) {
    if (/^[\p{L}\p{N}]$/u.test(ch)) return ch.toLocaleUpperCase();
    if (!/^[\s\p{P}\p{S}\p{M}\p{C}]$/u.test(ch)) break;
  }
  return "#";
}

export function renderConversationRow(
  c: Conversation, selected: boolean, onPick: (id: string) => void, doc: Document = document,
): HTMLButtonElement {
  const b = el("button", selected ? "conv sel" : "conv", "", doc);
  b.setAttribute("type", "button");
  const av = el("span", avatarClass(c.id), initialOf(c.title), doc);
  av.setAttribute("aria-hidden", "true");
  const col = el("span", "col", "", doc);
  const top = el("span", "row", "", doc);
  const name = safeText(c.title || "Unknown", doc);
  name.className = "name";
  name.setAttribute("dir", "auto");
  top.append(name, el("span", "time", formatTime(c.lastTs), doc));
  col.appendChild(top);
  const bottom = el("span", "row", "", doc);
  bottom.appendChild(el("span", "kind", c.kind === "group" ? "Group" : "Direct chat", doc));
  if (c.unread > 0 && !selected) bottom.appendChild(el("span", "badge", String(Math.min(c.unread, 999)), doc));
  col.appendChild(bottom);
  b.append(av, col);
  b.addEventListener("click", () => onPick(c.id));
  return b;
}

/** QR module matrix as a grid of <div> cells (no image decoding). */
export function renderQr(modules: boolean[][], doc: Document = document, label = "Linking QR code"): HTMLDivElement {
  const grid = el("div", "qr", "", doc);
  grid.setAttribute("role", "img");
  grid.setAttribute("aria-label", label);
  grid.style.setProperty("--n", String(modules.length));
  for (const row of modules) {
    for (const on of row) grid.appendChild(el("div", on ? "q1" : "q0", "", doc));
  }
  return grid;
}
