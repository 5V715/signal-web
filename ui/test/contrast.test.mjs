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
  ["text", "draft-spoiler", "spoiler text in the composer"],
  ["text", "menu-surface", "the chat list's row menu (raised)"],
  // The phone's selected row draws its time and kind in muted on subtle (final review 10).
  ["muted", "subtle", "selected row's time"],
];
const UI = [
  ["accent", "surface", "lock icon, pressed toggle border"], ["accent", "bg", "lock icon on the page"],
  ["primary", "surface", "send button"], ["primary", "bg", "send button on the page"],
  // Boundaries of inputs, the search field (on bg) and toggles.
  ["border-strong", "surface", "input, textarea, toggle"], ["border-strong", "bg", "search field"],
  // The row menu's in-flight entry (muted, exempt from 4.5:1) and its focus ring.
  ["muted", "menu-surface", "row menu entry in flight"], ["accent", "menu-surface", "row menu focus ring"],
];

const PALETTES = [["dark", ":root"], ["light", ':root[data-theme="light"]']];

for (const [name, sel] of PALETTES) {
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
  const dark = palette(":root");
  const light = palette(':root[data-theme="light"]');
  assert.deepEqual([...dark.keys()].sort(), [...light.keys()].sort());
  assert.match(CSS, /:root\s*\{\s*color-scheme:\s*dark;/);
  assert.match(CSS, /:root\[data-theme="light"\]\s*\{\s*color-scheme:\s*light;/);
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
  for (const sel of [".field input", ".search", ".composer textarea", ".toggle", ".secondary"]) {
    const at = css.indexOf("\n" + sel + " {");
    assert.ok(at >= 0, sel);
    const body = css.slice(at, css.indexOf("}", at));
    assert.match(body, /border: 1px solid var\(--border-strong\)/, sel);
  }
  const shell = readFileSync(new URL("../src/shell.css", import.meta.url), "utf8");
  const at = shell.indexOf(".dialog button {");
  assert.match(shell.slice(at, shell.indexOf("}", at)), /border: 1px solid var\(--border-strong\)/);
});

test("served palette defaults to dark", async () => {
  // The one source: dark on plain :root (no light first frame), light only via data-theme="light".
  const blocks = [...CSS.matchAll(/([^{}]+)\{[^}]*\}/g)].map((m) => m[1].replace(/\/\*[\s\S]*?\*\//g, "").trim());
  assert.deepEqual(blocks, [":root", ':root[data-theme="light"]'], "exactly two blocks");
  assert.ok(!/prefers-color-scheme|@media/.test(CSS), "the system preference is not read");
  assert.ok(!/data-theme="dark"/.test(CSS), "dark needs no attribute");
  const { servedPalette } = await import("../build.mjs");
  assert.equal(servedPalette(CSS), CSS, "served as written");
  assert.throws(() => servedPalette(":root { color-scheme: light; --bg: #fff; }"), /dark/);
  assert.throws(() => servedPalette(CSS + "@media (prefers-color-scheme: light) { :root { --bg: #fff; } }"), /prefers-color-scheme/);
  // Both built documents carry it, and nothing generated after it.
  const shellCss = readFileSync(new URL("../build/shell.css", import.meta.url), "utf8");
  assert.ok(shellCss.startsWith(CSS), "build/shell.css = palette + shell.css");
  const { RENDERER_SRCDOC } = await import("../build/renderer-bundle.js");
  assert.ok(RENDERER_SRCDOC.includes(CSS), "renderer style starts with the palette");
  for (const doc of [shellCss, RENDERER_SRCDOC]) assert.ok(!/prefers-color-scheme/.test(doc));
});

test("contrast formula matches known values", () => {
  assert.equal(contrast("#000000", "#ffffff").toFixed(2), "21.00");
  assert.equal(contrast("#ffffff", "#ffffff").toFixed(2), "1.00");
  assert.equal(contrast("#777777", "#ffffff").toFixed(2), "4.48");
});

// Print the table when asked (CONTRAST_TABLE=1 node --test test/contrast.test.mjs).
if (process.env.CONTRAST_TABLE) {
  for (const [name, sel] of PALETTES) {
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
    if (f === "install-reset.ts") {
      // "Load new build" names IndexedDB only to delete the service worker's database; it never opens or writes one.
      assert.ok(!/localStorage|sessionStorage|document\.cookie|\.open\(|\.put\(|\.add\(|\.transaction\(/.test(src), `${f} uses browser storage`);
      continue;
    }
    // shell.ts hands the page's IndexedDB to browserInstallStore ("Load new build" deletes the
    // service worker's database there), once and in exactly this form; nothing else.
    const WIRING = "indexedDB: globalThis.indexedDB,";
    const checked = f === "shell.ts" ? src.split(WIRING).join("") : src;
    if (f === "shell.ts") assert.equal(src.split(WIRING).length, 2, "shell.ts wires IndexedDB once");
    assert.ok(!/localStorage|sessionStorage|indexedDB|document\.cookie/.test(checked), `${f} uses browser storage`);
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

test("theme toggle is a 44 px target with a visible focus ring", () => {
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  const rule = (sel) => {
    let at = css.indexOf("\n" + sel + " {");
    if (at < 0) at = css.indexOf("\n" + sel + ", "); // first of a selector list
    assert.ok(at >= 0, sel);
    return css.slice(at, css.indexOf("}", at));
  };
  const body = rule(".theme-toggle");
  for (const dim of ["width", "height"]) {
    const m = new RegExp(`(?:^|[;{\\s])(?:min-)?${dim}:\\s*(\\d+)px`).exec(body);
    assert.ok(m && Number(m[1]) >= 44, dim);
  }
  assert.match(body, /color:\s*var\(--text-2\)/, "the icon is currentColor: checked text-2 on surface");
  assert.match(rule(".theme-toggle:focus-visible"), /outline:\s*2px solid var\(--accent\)/);
});

test("every renderer control is at least 44 px tall", () => {
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  // Every button, input and textarea class the renderer builds (inline text links in
  // message bodies, .link, are exempt as inline targets).
  const CONTROLS = [".primary", ".secondary", ".secondary.small", ".att-actions .secondary", ".toggle", ".search",
    ".more", ".field input", ".field select", ".composer textarea", ".send", ".ghost", ".theme-toggle", ".viewer-close", ".conv", ".range",
    ".reaction", ".reactions-tab", ".reactions-close"];
  for (const sel of CONTROLS) {
    let at = css.indexOf("\n" + sel + " {");
    if (at < 0) at = css.indexOf("\n" + sel + ", "); // first of a selector list
    assert.ok(at >= 0, sel);
    const body = css.slice(at, css.indexOf("}", at));
    const m = /(?:^|[;{\s])(?:min-)?height:\s*(\d+)px/.exec(body);
    assert.ok(m && Number(m[1]) >= 44, `${sel} height ${m?.[1]}`);
  }
});

test("the notifications and theme toggles share one rule", () => {
  const css = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  assert.ok(css.includes("\n.theme-toggle, .notify-toggle {"), "one size rule");
  assert.ok(css.includes("\n.theme-toggle:focus-visible, .notify-toggle:focus-visible {"), "one focus rule");
  assert.ok(!css.includes("\n.notify-toggle {"), "no duplicate size rule");
  assert.ok(!css.includes("\n.notify-toggle:focus-visible {"), "no duplicate focus rule");
  assert.ok(css.includes('.notify-toggle:not([data-state="off"]) { color: var(--accent); }'), "accent when on");
  assert.ok(!css.includes("notify-content"), "no dropdown styles left");
  const rule = (sel) => css.slice(css.indexOf("\n" + sel + " {"), css.indexOf("}", css.indexOf("\n" + sel + " {")));
  // The status line overlays what is under the buttons: nothing moves, clicks go through.
  assert.match(rule(".side-actions"), /position: relative;/);
  for (const decl of [/position: absolute;/, /z-index: 1;/, /top: calc\(100% \+ 4px\);/, /left: 0;/, /right: 0;/, /pointer-events: none;/,
    /background: var\(--surface\);/, /border: 1px solid var\(--border-strong\);/, /color: var\(--text\);/, /animation: notify-fade 2s forwards;/]) {
    assert.match(rule(".notify-status"), decl);
  }
  assert.match(css, /@media \(prefers-reduced-motion: reduce\) \{\s*\.notify-status \{ animation: none; \}\s*\}/);
});

// The sender-name colours (renderer.css) as text on the incoming bubble (surface), both themes.
const RCSS = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
for (const [name, sel, prefix] of [["dark", ":root", ""], ["light", ':root[data-theme="light"]', ':root\\[data-theme="light"\\] ']]) {
  test(`${name} sender-name colours meet 4.5:1 on the bubble`, () => {
    const surface = palette(sel).get("surface");
    for (let i = 0; i < 6; i++) {
      const m = new RegExp("(?<![\\]\\w] )" + prefix + "\\.sender\\.s" + i + " \\{ color: (#[0-9a-f]{6}); \\}").exec(RCSS);
      assert.ok(m, `${name} .sender.s${i}`);
      assert.ok(contrast(m[1], surface) >= 4.5, `${name} s${i}: ${contrast(m[1], surface).toFixed(2)}:1`);
    }
  });
}

test("the incoming bubble keeps the surface background and no rule paints the sender name", () => {
  assert.match(RCSS, /\.msg\.in \.bubble \{ background: var\(--surface\);/);
  for (const m of RCSS.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const sels = m[1].split(",").map((x) => x.trim());
    if (sels.some((x) => /\.sender\b|\.s[0-5]\b/.test(x))) {
      assert.ok(!/background/.test(m[2]), `rule "${m[1].trim()}" must not set a background`);
    }
  }
});

// Bind the deleted notice and the "Edited" label (inside .meta) to the measured pairs:
// muted on surface (incoming), on-primary-muted on primary (outgoing).
test("deleted notice and Edited label use the measured muted colours", () => {
  const rule = (sel) => {
    const m = new RegExp("(?:^|\n)" + sel.replace(/[.]/g, "\\.") + " \\{([^}]*)\\}").exec(RCSS);
    assert.ok(m, sel);
    return m[1];
  };
  assert.match(rule(".deleted"), /color:\s*var\(--muted\)/);
  assert.match(rule(".msg.out .deleted"), /color:\s*var\(--on-primary-muted\)/);
  assert.match(rule(".meta"), /color:\s*var\(--muted\)/);
  assert.match(rule(".msg.out .meta"), /color:\s*var\(--on-primary-muted\)/);
  assert.ok(!/(^|\n)\.deleted\s*\{[^}]*(background|opacity)/.test(RCSS), "no other paint on .deleted");
});

// Replies, mentions and spoilers: each rule is bound to the colour pair measured here, on the
// incoming (surface) and outgoing (primary) bubble and inside the quote box on each, both themes.
// [selector, property, colour variable, on background variable, minimum ratio]
const RICH_PAIRS = [
  [".quote", "background", "subtle", null, null],
  [".quote", "color", "text", "subtle", 4.5],
  [".msg.out .quote", "background", "primary-hover", null, null],
  [".msg.out .quote", "color", "on-primary", "primary-hover", 4.5],
  [".quote-author", "color", "text", "subtle", 4.5],
  [".msg.out .quote-author", "color", "on-primary", "primary-hover", 4.5],
  [".quote-warn", "color", "muted", "surface", 4.5],
  [".msg.out .quote-warn", "color", "on-primary-muted", "primary", 4.5],
  [".mention", "background", "primary-soft", null, null],
  [".mention", "color", "primary-soft-text", "primary-soft", 4.5],
  [".msg.out .mention", "background", "primary-hover", null, null],
  [".msg.out .mention", "color", "on-primary", "primary-hover", 4.5],
  // The cover's sparkle dots (no fill under them): the bright ones in the bubble's text colour
  // (4.5:1), the dim ones in its muted colour (a UI component, 3:1), on the bubble and in the
  // quote box on it; an outgoing failed bubble is --danger-solid. These ratios are of the colour
  // tokens, not of the rendered dots: a dot is about 2 px across with an anti-aliased edge, so
  // its rendered pixels blend towards the bubble. The tokens keep the dot colours from fading.
  [".spoiler", "--sp-dot", "text", "surface", 4.5],
  [".spoiler", "--sp-dot", "text", "subtle", 4.5],
  [".spoiler", "--sp-dot-2", "muted", "surface", 3],
  [".spoiler", "--sp-dot-2", "muted", "subtle", 3],
  [".msg.out .spoiler", "--sp-dot", "on-primary", "primary", 4.5],
  [".msg.out .spoiler", "--sp-dot", "on-primary", "primary-hover", 4.5],
  [".msg.out .spoiler", "--sp-dot", "on-primary", "danger-solid", 4.5],
  [".msg.out .spoiler", "--sp-dot-2", "on-primary-muted", "primary", 3],
  [".msg.out .spoiler", "--sp-dot-2", "on-primary-muted", "primary-hover", 3],
  [".msg.out .spoiler", "--sp-dot-2", "on-primary-muted", "danger-solid", 3],
  [".spoiler[role=\"button\"]:focus-visible", "outline", "accent", "surface", 3],
  [".msg.out .spoiler[role=\"button\"]:focus-visible", "outline-color", "on-primary", "primary", 3],
  ["button.quote:focus-visible", "outline", "accent", "surface", 3],
  [".msg.out button.quote:focus-visible", "outline-color", "on-primary", "primary", 3],
  [".msg.flash .bubble", "outline", "accent", "bg", 3],
  // The composer's mirror: its text, a spoiler's grey under it (Desktop's look, text visible).
  [".compose-mirror", "color", "text", "surface", 4.5],
  [".draft-spoiler", "background", "draft-spoiler", null, null],
  [".draft-mono-n", "background", "subtle", null, null],
  [".toast", "background", "subtle", null, null],
  [".toast", "color", "text", "subtle", 4.5],
];

function cssRule(sel) {
  const m = new RegExp("(?:^|\n)" + sel.replace(/[.[\]"()=:]/g, "\\$&") + " \\{([^}]*)\\}").exec(RCSS);
  assert.ok(m, `rule ${sel}`);
  return m[1];
}

for (const [name, sel] of PALETTES) {
  test(`${name} quote box, mention and spoiler colours are the measured pairs`, () => {
    const p = palette(sel);
    for (const [rule, prop, fg, bg, min] of RICH_PAIRS) {
      const body = cssRule(rule);
      const decl = new RegExp(`(?:^|[;{\\s])${prop}:\\s*(?:[^;]*\\s)?var\\(--${fg}\\)`).exec(body);
      assert.ok(decl, `${rule} { ${prop}: … var(--${fg}) }`);
      if (bg) {
        const r = contrast(p.get(fg), p.get(bg));
        assert.ok(r >= min, `${name} ${rule} ${fg} on ${bg}: ${r.toFixed(2)}:1`);
      }
    }
  });
}

// The composer's selection is a see-through colour over the mirror (text styles Task 5): the
// selected text (the mirror's glyphs under it, both blended) keeps 4.5:1 on the fills it sits on.
// [text colour, fill, minimum ratio while selected]
const SELECTED = [
  ["text", "surface", 4.5],
  ["text", "subtle", 4.5],                    // a monospace stand-in
  ["primary-soft-text", "primary-soft", 4.5], // a mention
];
// Named exception (fix round 1, owner sign-off in the PR): the dark spoiler grey is a mid grey, so
// any accent tint lowers it below 4.5:1 while selected (about 2.9:1); unselected it has 4.5:1.
const SELECTED_SPOILER_MIN = { dark: 2.8, light: 4.5 };
for (const [name, sel] of PALETTES) {
  test(`${name} composer selection keeps the selected text readable`, () => {
    const p = palette(sel);
    const m = /^rgba\((\d+), (\d+), (\d+), (0\.\d+)\)$/.exec(p.get("draft-selection") ?? "");
    assert.ok(m, `--draft-selection is rgba(): ${p.get("draft-selection")}`);
    const over = [1, 2, 3].map((i) => Number(m[i]));
    const a = Number(m[4]);
    const blend = (hex) => "#" + [1, 3, 5].map((i, k) => Math.round(over[k] * a + parseInt(hex.slice(i, i + 2), 16) * (1 - a))
      .toString(16).padStart(2, "0")).join("");
    const ratio = (fg, bg) => contrast(blend(p.get(fg)), blend(p.get(bg)));
    for (const [fg, bg, min] of SELECTED) {
      assert.ok(ratio(fg, bg) >= min, `${name} selected ${fg} on ${bg}: ${ratio(fg, bg).toFixed(2)}:1`);
    }
    const sp = ratio("text", "draft-spoiler");
    assert.ok(sp >= SELECTED_SPOILER_MIN[name], `${name} selected text on draft-spoiler: ${sp.toFixed(2)}:1`);
    if (name === "dark") assert.ok(sp < 4.5, "the exception is still needed (else drop it)");
  });
}

test("hidden spoilers draw only the measured dot colours: no opacity, blur or see-through colour", () => {
  for (const rule of [".spoiler", ".msg.out .spoiler", ".spoiler::before, .spoiler::after"]) {
    const body = cssRule(rule);
    assert.ok(!/opacity|filter|blur|rgba|hsla|#[0-9a-f]{3}|mix-blend/i.test(body), `${rule}: ${body}`);
    // The only colours are the two measured dot colours; the gaps between dots are transparent.
    const colours = body.replace(/var\(--sp-r\d\)/g, "").match(/var\(--[a-z0-9-]+\)|transparent/g) ?? [];
    for (const c of colours) assert.ok(["var(--sp-dot)", "var(--sp-dot-2)", "transparent", "var(--text)", "var(--muted)", "var(--on-primary)", "var(--on-primary-muted)"].includes(c), `${rule}: ${c}`);
  }
  assert.ok(!/\.spoiler[^{]*\{[^}]*(opacity|filter)/.test(RCSS), "no other spoiler rule fades it");
  // The one opacity: the second dot layer blinks fully on or off (sp-blink, steps(1)), never half.
  const blink = /@keyframes sp-blink \{([\s\S]*?\})\s*\}/.exec(RCSS)?.[1] ?? "";
  assert.deepEqual([...blink.matchAll(/opacity: ([^;]+);/g)].map((m) => m[1]).filter((v) => v !== "0" && v !== "1"), []);
  // The quote's mentions are plain text in the quote colour (Desktop: a plain @name).
  assert.match(cssRule(".quote .mention"), /background:\s*none/);
  assert.match(cssRule(".quote .mention"), /color:\s*inherit/);
});

// Reaction chips and the reactor list. The chips sit under the bubble on the page (--bg), the
// same for incoming (surface) and outgoing (primary) bubbles: their own fill carries the text,
// their border is the boundary against the page. The list is a dialog on --surface.
// [selector, property, colour variable, on background variable, minimum ratio]
const REACTION_PAIRS = [
  [".reaction-pill", "background", "surface", null, null],
  [".reaction-pill", "color", "text", "surface", 4.5],
  [".reaction-pill", "border", "border-strong", "bg", 3],
  [".reaction-count", "color", "text-2", "surface", 4.5],
  [".reaction.mine .reaction-pill", "background", "primary-soft", null, null],
  [".reaction.mine .reaction-pill", "border-color", "accent", "bg", 3],
  [".reaction.mine .reaction-pill", "color", "primary-soft-text", "primary-soft", 4.5],
  [".reaction.mine .reaction-count", "color", "primary-soft-text", "primary-soft", 4.5],
  [".reaction:focus-visible .reaction-pill", "outline", "accent", "bg", 3],
  [".reactions-box", "background", "surface", null, null],
  [".reactions-box", "color", "text", "surface", 4.5],
  [".reactions-box", "border", "border", null, null],
  [".reactions-tab", "background", "surface", null, null],
  [".reactions-tab", "color", "text-2", "surface", 4.5],
  [".reactions-tab[aria-selected=\"true\"]", "background", "primary-soft", null, null],
  [".reactions-tab[aria-selected=\"true\"]", "color", "primary-soft-text", "primary-soft", 4.5],
  [".reactions-tab[aria-selected=\"true\"]", "border-color", "accent", "surface", 3],
  [".reactions-tab:focus-visible", "outline", "accent", "surface", 3],
  [".reactions-panel:focus-visible", "outline", "accent", "surface", 3],
  [".reactor-name", "color", "text", "surface", 4.5],
  [".reactions-close", "background", "surface", null, null],
  [".reactions-close", "color", "text", "surface", 4.5],
  [".reactions-close", "border", "border-strong", "surface", 3],
  [".reactions-close:focus-visible", "outline", "accent", "surface", 3],
  [".reactions-dialog", "background", "overlay", null, null],
];

for (const [name, sel] of PALETTES) {
  test(`${name} reaction chips and the reactor list use the measured pairs`, () => {
    const p = palette(sel);
    for (const [rule, prop, fg, bg, min] of REACTION_PAIRS) {
      const body = cssRule(rule);
      const decl = new RegExp(`(?:^|[;{\\s])${prop}:\\s*(?:[^;]*\\s)?var\\(--${fg}\\)`).exec(body);
      assert.ok(decl, `${rule} { ${prop}: … var(--${fg}) }`);
      if (bg) {
        const r = contrast(p.get(fg), p.get(bg));
        assert.ok(r >= min, `${name} ${rule} ${fg} on ${bg}: ${r.toFixed(2)}:1`);
      }
    }
  });
}

test("reaction chips look the same beside both bubbles and paint nothing else", () => {
  // No rule restyles the chips or the list by bubble direction (they never sit on the bubble).
  for (const m of RCSS.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const sels = m[1].split(",").map((x) => x.trim());
    if (sels.some((x) => /\.reaction|\.reactor/.test(x))) {
      assert.ok(!sels.some((x) => /\.msg\.(out|in)\b|\.bubble/.test(x)), `rule "${m[1].trim()}" depends on the bubble`);
      assert.ok(!/opacity|filter|rgba|transparent/.test(m[2]), `rule "${m[1].trim()}" fades a measured pair`);
    }
  }
  // The row has no fill of its own (the page shows through) and never overlaps the bubble.
  const row = cssRule(".reactions");
  assert.ok(!/background/.test(row), "no background on the row");
  assert.ok(!/margin[^:]*:\s*-/.test(row), "no negative margin");
  // The button is only the 44 px target: its fill is transparent, the pill carries the pair.
  assert.match(cssRule(".reaction"), /background:\s*none/);
});

// Send actions (PR 4, Task 5): the per-message actions button sits on the page (--bg) beside
// the bubble; the menu, the reaction picker and the delete confirmation are dialogs on
// --surface; the reply and edit bars and the member list sit in the composer on --bg.
// [selector, property, colour variable, on background variable, minimum ratio]
const ACTION_PAIRS = [
  [".msg-actions", "background", "bg", null, null],
  [".msg-actions", "color", "text-2", "bg", 4.5],
  [".msg-actions:focus-visible", "outline", "accent", "bg", 3],
  [".action-menu", "background", "overlay", null, null],
  [".action-box", "background", "surface", null, null],
  [".action-box", "border", "border", null, null],
  [".action-item", "background", "surface", null, null],
  [".action-item", "color", "text", "surface", 4.5],
  [".action-item:focus-visible", "outline", "accent", "surface", 3],
  // A disabled entry (exempt from 4.5:1) stays legible: at least 3:1.
  [".action-item[aria-disabled=\"true\"]", "color", "muted", "surface", 3],
  // The chat header's menu button (desktop "More Info" ⋯, a ghost on --surface) and its dialog.
  [".pane-head .overflow", "color", "text-2", "surface", 4.5],
  [".pane-head .overflow:focus-visible", "outline", "accent", "surface", 3],
  [".overflow-menu", "background", "overlay", null, null],
  [".react-picker", "background", "overlay", null, null],
  [".react-box", "background", "surface", null, null],
  [".react-box", "border", "border", null, null],
  [".react-emoji", "background", "surface", null, null],
  [".react-emoji", "color", "text", "surface", 4.5],
  [".react-emoji", "border", "border-strong", "surface", 3],
  [".react-emoji[aria-pressed=\"true\"]", "background", "primary-soft", null, null],
  [".react-emoji[aria-pressed=\"true\"]", "border-color", "accent", "surface", 3],
  [".react-emoji[aria-pressed=\"true\"]", "color", "primary-soft-text", "primary-soft", 4.5],
  [".react-emoji:focus-visible", "outline", "accent", "surface", 3],
  [".delete-confirm", "background", "overlay", null, null],
  [".delete-box", "background", "surface", null, null],
  [".delete-box", "color", "text", "surface", 4.5],
  [".delete-box", "border", "border", null, null],
  [".delete-text", "color", "text-2", "surface", 4.5],
  [".delete-everyone", "background", "danger-solid", null, null],
  [".delete-everyone", "color", "on-primary", "danger-solid", 4.5],
  [".delete-everyone:focus-visible", "outline", "accent", "surface", 3],
  [".reply-bar", "background", "surface", null, null],
  [".reply-bar", "border", "border-strong", "bg", 3],
  [".reply-bar .quote", "background", "subtle", null, null],
  [".reply-bar .quote", "color", "text", "subtle", 4.5],
  [".reply-close", "background", "surface", null, null],
  [".reply-close", "color", "text", "surface", 4.5],
  [".reply-close", "border", "border-strong", "surface", 3],
  [".reply-close:focus-visible", "outline", "accent", "surface", 3],
  [".edit-bar", "background", "surface", null, null],
  [".edit-bar", "border", "border-strong", "bg", 3],
  [".edit-title", "color", "text", "surface", 4.5],
  [".edit-discard", "background", "surface", null, null],
  [".edit-discard", "color", "text", "surface", 4.5],
  [".edit-discard", "border", "border-strong", "surface", 3],
  [".edit-discard:focus-visible", "outline", "accent", "surface", 3],
  [".mention-list", "background", "surface", null, null],
  [".mention-list", "border", "border-strong", "bg", 3],
  [".mention-option", "color", "text", "surface", 4.5],
  [".mention-option[aria-selected=\"true\"]", "background", "primary-soft", null, null],
  [".mention-option[aria-selected=\"true\"]", "color", "primary-soft-text", "primary-soft", 4.5],
  [".mention-option[aria-selected=\"true\"]", "outline", "accent", "surface", 3],
  [".meta-failed", "color", "on-primary", "primary", 4.5],
  [".meta-failed", "color", "on-primary", "danger-solid", 4.5],
  [".meta-failed:focus-visible", "outline", "on-primary", "primary", 3],
];

for (const [name, sel] of PALETTES) {
  test(`${name} message actions, bars, picker and confirmation use the measured pairs`, () => {
    const p = palette(sel);
    for (const [rule, prop, fg, bg, min] of ACTION_PAIRS) {
      const body = cssRule(rule);
      const decl = new RegExp(`(?:^|[;{\\s])${prop}:\\s*(?:[^;]*\\s)?var\\(--${fg}\\)`).exec(body);
      assert.ok(decl, `${rule} { ${prop}: … var(--${fg}) }`);
      if (bg) {
        const r = contrast(p.get(fg), p.get(bg));
        assert.ok(r >= min, `${name} ${rule} ${fg} on ${bg}: ${r.toFixed(2)}:1`);
      }
    }
  });
}

test("the new controls are 44 px targets and fade no measured pair", () => {
  for (const sel of [".msg-actions", ".action-item", ".react-emoji", ".reply-close", ".edit-discard", ".delete-everyone", ".mention-option", ".meta-failed"]) {
    const body = cssRule(sel);
    const h = /(?:^|[;{\s])(?:min-)?height:\s*(\d+)px/.exec(body);
    assert.ok(h && Number(h[1]) >= 44, `${sel} height ${h?.[1]}`);
    if (![".action-item", ".mention-option", ".delete-everyone", ".meta-failed"].includes(sel)) {
      const w = /(?:^|[;{\s])(?:min-)?width:\s*(\d+)px/.exec(body);
      assert.ok(w && Number(w[1]) >= 44, `${sel} width ${w?.[1]}`);
    }
  }
  for (const m of RCSS.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    if (/\.(msg-actions|action-|react-|delete-|reply-|edit-|mention-|meta-failed|confirm-)/.test(m[1])) {
      assert.ok(!/opacity|filter|rgba|transparent/.test(m[2]), `rule "${m[1].trim()}" fades a measured pair`);
    }
  }
});

test("loading indicators use measured pairs and stop moving for reduced motion", () => {
  // The bar's segment (--accent) and outline (--border-strong) are UI pairs measured on
  // --surface and --bg above; the text is --muted, measured on both too.
  for (const [f, b] of [["accent", "surface"], ["accent", "bg"], ["border-strong", "surface"], ["border-strong", "bg"]]) {
    assert.ok(UI.some(([x, y]) => x === f && y === b), `${f} on ${b} is measured`);
  }
  assert.ok(TEXT.some(([x, y]) => x === "muted" && y === "surface") && TEXT.some(([x, y]) => x === "muted" && y === "bg"));
  // One shared file, in both documents (ui/build.mjs); the two stylesheets keep no copy of it.
  const LCSS = readFileSync(new URL("../src/loading.css", import.meta.url), "utf8");
  const SCSS = readFileSync(new URL("../src/shell.css", import.meta.url), "utf8");
  for (const other of [RCSS, SCSS]) assert.ok(!/\.progress|@keyframes progress/.test(other), "no second copy");
  const B = readFileSync(new URL("../build.mjs", import.meta.url), "utf8");
  assert.match(B, /palette \+ loading \+ readFileSync\(join\(SRC, "renderer", "renderer\.css"\)/);
  assert.match(B, /palette \+ loading \+ readFileSync\(join\(SRC, "shell\.css"\)/);
  for (const css of [LCSS]) {
    const rule = (sel) => {
      const m = new RegExp("(?:^|\n)" + sel.replace(/[.[\]"()=:-]/g, "\\$&") + " \\{([^}]*)\\}").exec(css);
      assert.ok(m, `rule ${sel}`);
      return m[1];
    };
    assert.match(rule(".loading"), /color: var\(--muted\)/);
    assert.match(rule(".progress"), /border: 1px solid var\(--border-strong\)/);
    assert.match(rule(".progress-fill"), /background: var\(--accent\)/);
    for (const m of css.matchAll(/([^{}]*\.(?:loading|progress)[^{}]*)\{([^{}]*)\}/g)) {
      assert.ok(!/opacity|filter|rgba|transparent/.test(m[2]), `rule "${m[1].trim()}" fades a measured pair`);
    }
    assert.match(css, /@media \(prefers-reduced-motion: reduce\) \{\s*\.progress\.indeterminate \{ display: none; \}\s*\}/);
  }
});
