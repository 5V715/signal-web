// SPDX-License-Identifier: AGPL-3.0-only
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { installDom, elements, textOf } from "./dom.mjs";

let T;
before(async () => {
  installDom();
  T = await import("../build/renderer/text.js");
});

test("bidi_override_is_made_visible", () => {
  const controls = [0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x200e, 0x200f];
  for (const cp of controls) {
    const s = `abc${String.fromCodePoint(cp)}def`;
    const node = T.safeText(s);
    const text = node.textContent;
    assert.ok(!text.includes(String.fromCodePoint(cp)), `U+${cp.toString(16)} must not survive raw`);
    const label = `⟨U+${cp.toString(16).toUpperCase().padStart(4, "0")}⟩`;
    assert.ok(text.includes(label), `expected ${label} in ${text}`);
    const spans = elements(node).filter((e) => e.tagName === "SPAN" && e.textContent === label);
    assert.equal(spans.length, 1, "control rendered in its own span");
    assert.equal(text, `abc${label}def`);
  }
  // classic filename spoof
  assert.equal(T.safeText("invoice‮fdp.exe").textContent, "invoice⟨U+202E⟩fdp.exe");
});

test("zalgo_is_clamped", () => {
  const zalgo = "Z" + "́̂̃̄̅̆̇̈̉̊".repeat(20) + "á̂o";
  const text = T.safeText(zalgo).textContent;
  assert.equal(text, "Ź̂̃̄á̂o");
  // runs of exactly 4 survive untouched; astral combining marks count too
  assert.equal(T.clampText("é́́́"), "é́́́");
  assert.equal(T.clampText("e" + "\u{1D167}".repeat(9)), "e" + "\u{1D167}".repeat(4));
});

test("long_text_is_capped_at_64_kib", () => {
  const big = "a".repeat(200_000);
  const out = T.clampText(big);
  assert.ok(new TextEncoder().encode(out).length <= T.MAX_TEXT_BYTES + 64, "capped (plus marker)");
  assert.equal(T.MAX_TEXT_BYTES, 64 * 1024);
  assert.ok(out.endsWith(T.TRUNCATED_MARK));
  // never splits a surrogate pair
  const emoji = "😀".repeat(20_000); // 4 bytes each
  const e = T.clampText(emoji);
  assert.ok(e.isWellFormed());
  assert.equal(T.clampText("short"), "short");
});

test("links_are_buttons_not_anchors", () => {
  const opened = [];
  const nodes = T.linkify("see https://example.org/a?b=1, and http://xn--80ak6aa92e.com. ok", (u) => opened.push(u));
  const els = nodes.flatMap((n) => elements(n));
  assert.equal(els.filter((e) => e.tagName === "A").length, 0);
  const buttons = els.filter((e) => e.tagName === "BUTTON");
  assert.equal(buttons.length, 2);
  for (const b of buttons) {
    assert.equal(b.getAttribute("type"), "button");
    assert.equal(b.getAttribute("href"), null);
    assert.ok(!b.getAttributeNames().some((n) => n.startsWith("on")), "no inline handlers");
  }
  assert.equal(buttons[0].textContent, "https://example.org/a?b=1");
  assert.equal(buttons[1].textContent, "http://xn--80ak6aa92e.com");
  assert.equal(textOf(nodes), "see https://example.org/a?b=1, and http://xn--80ak6aa92e.com. ok");
  buttons[0].dispatchEvent(new globalThis.document.defaultView.Event("click"));
  assert.deepEqual(opened, ["https://example.org/a?b=1"]);
});

test("non_http_schemes_are_not_linkified", () => {
  for (const s of ["javascript:alert(1)", "data:text/html,<b>", "file:///etc/passwd", "ftp://x.y/"]) {
    const els = T.linkify(s, () => {}).flatMap((n) => elements(n));
    assert.equal(els.filter((e) => e.tagName === "BUTTON").length, 0, s);
  }
});

test("bidi_controls_split_links", () => {
  const nodes = T.linkify("https://good.example‮evil", () => {});
  const btn = nodes.flatMap((n) => elements(n)).find((e) => e.tagName === "BUTTON");
  assert.equal(btn.textContent, "https://good.example");
  assert.ok(textOf(nodes).includes("⟨U+202E⟩"));
});
