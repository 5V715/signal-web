// SPDX-License-Identifier: AGPL-3.0-only
// WCAG 2.x contrast of the main colour pairs of both palettes (src/palette.css):
// text >= 4.5:1, UI components and graphics >= 3:1.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const CSS = readFileSync(new URL("../src/palette.css", import.meta.url), "utf8");

/** The `--name: #rrggbb` custom properties of the block opened by `selector`. */
function palette(selector) {
  const at = CSS.indexOf(selector + " {");
  assert.ok(at >= 0, `${selector} block`);
  const body = CSS.slice(at, CSS.indexOf("}", at));
  const out = new Map();
  for (const m of body.matchAll(/--([a-z0-9-]+):\s*([^;]+);/g)) out.set(m[1], m[2].trim());
  return out;
}

const channel = (c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
function luminance(hex) {
  const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(hex);
  assert.ok(m, `not a #rrggbb colour: ${hex}`);
  const [r, g, b] = m.slice(1).map((h) => channel(parseInt(h, 16) / 255));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
export function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

// [foreground, background, where]
const TEXT = [
  ["text", "bg", "body text"], ["text", "surface", "cards, list, bubbles"], ["text-2", "surface", "secondary text"],
  ["text-2", "subtle", "'load older' button"], ["muted", "surface", "times, meta"], ["muted", "bg", "empty pane"],
  ["text", "primary-soft", "selected row"], ["muted", "primary-soft", "selected row time"],
  ["on-primary", "primary", "primary button, outgoing bubble"], ["on-primary", "primary-hover", "primary button hover"],
  ["on-primary-muted", "primary", "outgoing bubble meta"], ["primary-soft-text", "primary-soft", "pill, pressed toggle"],
  ["danger", "surface", "error text"], ["danger", "danger-bg", "danger card, error note"],
  ["on-primary", "danger-solid", "failed bubble"], ["on-primary", "alert-solid", "build banner"],
  ["warn-text", "warn-bg", "warning card, pill, banner"], ["warn-text-2", "warn-bg", "warning note"],
  ["ok-text", "ok-bg", "online pill, ok note"], ["text", "danger-bg", "danger card text"],
  ["text", "warn-bg", "warning card text"], ["muted", "danger-bg", "danger card fine print"],
  ["muted", "warn-bg", "warning card fine print"], ["text", "subtle", "text on subtle fills"],
];
const UI = [
  ["accent", "surface", "lock icon, pressed toggle border"], ["accent", "bg", "lock icon on the page"],
  ["primary", "surface", "send button"], ["primary", "bg", "send button on the page"],
  // Boundaries of inputs, the search field (on bg), toggles and the theme control.
  ["border-strong", "surface", "input, textarea, toggle, theme control"], ["border-strong", "bg", "search field"],
];

for (const [name, sel] of [["light", ":root"], ["dark", ':root[data-theme="dark"]']]) {
  test(`${name} palette meets WCAG contrast`, () => {
    const p = palette(sel);
    const ratio = (f, b) => contrast(p.get(f), p.get(b));
    for (const [f, b, where] of TEXT) {
      assert.ok(ratio(f, b) >= 4.5, `${name} text ${f} on ${b} (${where}): ${ratio(f, b).toFixed(2)}:1`);
    }
    for (const [f, b, where] of UI) {
      assert.ok(ratio(f, b) >= 3, `${name} UI ${f} on ${b} (${where}): ${ratio(f, b).toFixed(2)}:1`);
    }
  });
}

test("both palettes define the same colours", () => {
  const light = palette(":root");
  const dark = palette(':root[data-theme="dark"]');
  assert.deepEqual([...dark.keys()].sort(), [...light.keys()].sort());
  assert.match(CSS, /:root\s*\{\s*color-scheme:\s*light;/);
  assert.match(CSS, /:root\[data-theme="dark"\]\s*\{\s*color-scheme:\s*dark;/);
});

test("the QR code stays dark-on-light in both themes", () => {
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  const rule = (sel) => {
    const m = new RegExp(sel.replace(/[.]/g, "\\.") + "\\s*\\{([^}]*)\\}").exec(css);
    assert.ok(m, sel);
    return m[1];
  };
  // Fixed colours, never palette variables.
  assert.match(rule(".q1"), /background:\s*#1b1d22;/);
  assert.match(rule(".q0"), /background:\s*#fff;/);
  assert.match(rule(".qrbox"), /background:\s*#fff;/);
  assert.ok(!/var\(/.test(rule(".q1") + rule(".q0")));
  assert.ok(contrast("#1b1d22", "#ffffff") >= 7);
});

test("avatar initials are readable in both themes (fixed colours)", () => {
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  const avatars = [...css.matchAll(/\.c[0-5] \{ background: (#[0-9a-f]{6}); \}/g)].map((m) => m[1]);
  assert.equal(avatars.length, 6);
  for (const c of avatars) assert.ok(contrast("#ffffff", c) >= 4.5, `${c}: ${contrast("#ffffff", c).toFixed(2)}`);
});

test("every input, search and toggle boundary uses the checked border colour", () => {
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  for (const sel of [".field input", ".search", ".composer textarea", ".toggle", ".seg", ".secondary"]) {
    const at = css.indexOf("\n" + sel + " {");
    assert.ok(at >= 0, sel);
    const body = css.slice(at, css.indexOf("}", at));
    assert.match(body, /border: 1px solid var\(--border-strong\)/, sel);
  }
  const shell = readFileSync(new URL("../src/shell.css", import.meta.url), "utf8");
  const at = shell.indexOf(".dialog button {");
  assert.match(shell.slice(at, shell.indexOf("}", at)), /border: 1px solid var\(--border-strong\)/);
});

test("system dark applies before the first theme update (generated from the one dark block)", async () => {
  const { servedPalette } = await import("../build.mjs");
  const served = servedPalette(CSS);
  assert.ok(served.startsWith(CSS), "the source palette, unchanged, first");
  const media = /@media \(prefers-color-scheme: dark\) \{\s*:root:not\(\[data-theme="light"\]\) \{([^}]*)\}\s*\}/.exec(served);
  assert.ok(media, "generated media block");
  const decls = (body) => [...body.matchAll(/(--[a-z0-9-]+|color-scheme):\s*([^;]+);/g)].map((m) => m[1] + ":" + m[2].trim());
  const darkBody = /:root\[data-theme="dark"\]\s*\{([^}]*)\}/.exec(CSS)[1];
  assert.deepEqual(decls(media[1]), decls(darkBody), "identical to the dark block");
  assert.ok(decls(media[1]).includes("color-scheme:dark"));
  assert.throws(() => servedPalette(":root { --bg: #fff; }"), /no :root\[data-theme/);
  // Both built documents carry it.
  const shellCss = readFileSync(new URL("../build/shell.css", import.meta.url), "utf8");
  assert.ok(shellCss.startsWith(served), "build/shell.css = served palette + shell.css");
  const { RENDERER_SRCDOC } = await import("../build/renderer-bundle.js");
  assert.ok(RENDERER_SRCDOC.includes(served), "renderer style starts with the served palette");
});

test("contrast formula matches known values", () => {
  assert.equal(contrast("#000000", "#ffffff").toFixed(2), "21.00");
  assert.equal(contrast("#ffffff", "#ffffff").toFixed(2), "1.00");
  assert.equal(contrast("#777777", "#ffffff").toFixed(2), "4.48");
});

// Print the table when asked (CONTRAST_TABLE=1 node --test test/contrast.test.mjs).
if (process.env.CONTRAST_TABLE) {
  for (const [name, sel] of [["light", ":root"], ["dark", ':root[data-theme="dark"]']]) {
    const p = palette(sel);
    for (const [f, b, where] of [...TEXT, ...UI]) {
      console.log(`${name}\t${f} ${p.get(f)} on ${b} ${p.get(b)}\t${contrast(p.get(f), p.get(b)).toFixed(2)}\t${where}`);
    }
  }
}

test("the theme is never kept in browser storage", async () => {
  const { readdirSync } = await import("node:fs");
  const dir = new URL("../src/", import.meta.url);
  const files = readdirSync(dir, { recursive: true }).filter((f) => /\.(ts|mts|css)$/.test(f));
  assert.ok(files.length > 5);
  for (const f of files) {
    const src = readFileSync(new URL(f, dir), "utf8");
    assert.ok(!/localStorage|sessionStorage|indexedDB|document\.cookie/.test(src), `${f} uses browser storage`);
  }
});

test("viewer close and tile action buttons are at least 44 px touch targets", () => {
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  // .att-actions .secondary: every tile button (Show, Close, Save, Keep/Kept, Full screen), one row height.
  for (const sel of [".viewer-close", ".att-actions .secondary"]) {
    const at = css.indexOf("\n" + sel + " {");
    assert.ok(at >= 0, sel);
    const body = css.slice(at, css.indexOf("}", at));
    for (const dim of ["width", "height"]) {
      const m = new RegExp(`(?:^|[;{\\s])(?:min-)?${dim}:\\s*(\\d+)px`).exec(body);
      assert.ok(m && Number(m[1]) >= 44, `${sel} ${dim}`);
    }
  }
});
