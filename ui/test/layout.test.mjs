// SPDX-License-Identifier: AGPL-3.0-only
// The renderer document never grows taller than its frame: the build banner (and the core-failed
// bar) sit above the screen in a column, the screen takes the rest, and nothing positioned inside
// a scroll area escapes it into the page's scrollable overflow ("I can scroll below the UI").
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const CSS = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8")
  .replace(/\/\*[\s\S]*?\*\//g, "");

/** [selector list, Map(property -> value)] for every innermost `selector { declarations }`. */
const RULES = [...CSS.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map((m) => {
  const decls = new Map();
  for (const d of m[2].split(";")) {
    const i = d.indexOf(":");
    if (i > 0) decls.set(d.slice(0, i).trim(), d.slice(i + 1).trim());
  }
  return [m[1].trim().split(",").map((s) => s.trim()), decls];
});

/** The value of `prop` for exactly `selector` (the last rule wins), or undefined. */
function prop(selector, name) {
  let v;
  for (const [sels, decls] of RULES) if (sels.includes(selector) && decls.has(name)) v = decls.get(name);
  return v;
}

test("renderer_body_is_a_column_banner_on_top_screen_takes_the_rest", () => {
  assert.equal(prop("body", "display"), "flex");
  assert.equal(prop("body", "flex-direction"), "column");
  assert.equal(prop(".build-banner", "flex"), "none", "the banner keeps its height and stays visible");
  assert.equal(prop(".note.err.core-failed", "flex"), "none", "the core-failed bar keeps its height");
  assert.equal(prop(".note.err.core-failed", "align-self"), "stretch", "full-width bar in the column");
  assert.match(prop(".app", "flex") ?? "", /^1 1 0(px|%)?$|^1 1 auto$|^1$/, ".app takes the rest of the frame");
  assert.equal(prop(".app", "min-height"), "0", ".app may shrink below its content");
  assert.equal(prop(".app", "overflow-y"), "auto", "a screen taller than the rest scrolls inside .app");
  assert.equal(prop(".app", "position"), "relative", "absolutely positioned leftovers stay inside .app");
});

test("renderer_sizes_nothing_by_the_viewport", () => {
  // 100vh is the frame's height: with the banner above it the page is taller than the frame.
  const vh = RULES.filter(([, d]) => [...d.values()].some((v) => /\d(\.\d+)?[sld]?vh\b/.test(v)))
    .map(([s, d]) => `${s.join(",")} { ${[...d].filter(([, v]) => /vh\b/.test(v)).map(([k, v]) => `${k}: ${v}`).join("; ")} }`);
  assert.deepEqual(vh, []);
});

test("cards_center_without_clipping_their_top_in_the_app_scroller", () => {
  // align-self: center overflows above the scroll origin (unreachable) when the card is taller
  // than .app; auto margins centre and never go negative.
  assert.notEqual(prop(".app > .card", "align-self"), "center");
  assert.equal(prop(".app > .card", "margin"), "auto");
});

test("scroll_containers_are_containing_blocks_for_their_absolute_descendants", () => {
  // An absolutely positioned descendant (a visually hidden .vh label in a message) whose
  // containing block is outside the scroll area is not clipped by it: its static position far
  // down the history becomes the page's scrollable overflow.
  const scrollers = new Set();
  for (const [sels, d] of RULES) {
    for (const k of ["overflow", "overflow-x", "overflow-y"]) {
      if (/\b(auto|scroll)\b/.test(d.get(k) ?? "")) for (const s of sels) scrollers.add(s);
    }
  }
  assert.ok(scrollers.has(".messages") && scrollers.has(".list"), "the main scroll areas are found");
  const loose = [...scrollers].filter((s) => !/^(relative|absolute|fixed|sticky)$/.test(prop(s, "position") ?? ""));
  assert.deepEqual(loose, [], "scroll containers without a position");
});

test("link_screen_qr_column_shrinks_on_narrow_frames", () => {
  // flex: 0 0 auto kept the QR column at its max-content width (its one-line note): wider than a
  // 380 px frame, so the link screen overflowed sideways.
  const flex = (prop(".card.wide > .stack.center", "flex") ?? "").split(/\s+/);
  assert.notEqual(flex[1], "0", "the QR column may shrink");
  assert.equal(prop(".card.wide > .stack.center", "min-width"), "0");
  // The 264 px QR box does not shrink (fixed module size): the paddings around it do.
  assert.match(prop(".card.wide", "padding") ?? "", /^clamp\(12px, /);
  assert.match(prop(".app:has(> .card)", "padding") ?? "", /^clamp\(8px, /);
});

test("pair_card_padding_narrows_so_the_qr_fits_at_320px", () => {
  // At 320 px the .app padding left the narrow card 235 px of content for a 238 px QR box.
  assert.match(prop(".card.narrow", "padding") ?? "", /^clamp\(20px, /);
});

const MARKER = "/* ---- phone and tablet ---- */";

/** The selector lists of every innermost rule of `css` (comments removed). */
function selectorsOf(css) {
  const plain = css.replace(/\/\*[\s\S]*?\*\//g, "");
  return [...plain.matchAll(/([^{}]+)\{[^{}]*\}/g)].map((m) => m[1].trim().split(",").map((s) => s.trim()));
}

test("phone_and_tablet_rules_are_scoped_to_the_layout_attributes", () => {
  const raw = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  const at = raw.indexOf(MARKER);
  assert.ok(at > 0, "the section marker is there");
  assert.equal(raw.indexOf(MARKER, at + 1), -1, "one section");
  const after = selectorsOf(raw.slice(at));
  assert.ok(after.length > 0, "the section has rules");
  const loose = after.flat().filter((s) => !s.startsWith(":root[data-layout") && !s.startsWith(":root[data-touch"));
  assert.deepEqual(loose, [], "a rule of the section without the layout prefix would apply on desktop");
  const before = selectorsOf(raw.slice(0, at)).flat();
  assert.deepEqual(before.filter((s) => /data-layout|data-touch/.test(s)), [], "desktop rules never mention the layout");
  // Desktop has only the chat header's menu ("More Info", pin from web Task 5); the list's ⋮
  // stays hidden there and unstyled.
  assert.deepEqual(before.filter((s) => /\.overflow\b/.test(s)),
    [".pane-head .overflow", ".pane-head .overflow:focus-visible", ".overflow-menu"], "desktop styles only the header's menu");
});

test("phone_and_tablet_top_bars_are_one_56px_line_without_the_moved_buttons", () => {
  const raw = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  const section = raw.slice(raw.indexOf(MARKER)).replace(/\/\*[\s\S]*?\*\//g, "");
  const rules = [...section.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map((m) => {
    const decls = new Map();
    for (const d of m[2].split(";")) {
      const i = d.indexOf(":");
      if (i > 0) decls.set(d.slice(0, i).trim(), d.slice(i + 1).trim());
    }
    return [m[1].trim().split(",").map((s) => s.trim()), decls];
  });
  const val = (selector, name) => {
    let v;
    for (const [sels, decls] of rules) if (sels.includes(selector) && decls.has(name)) v = decls.get(name);
    return v;
  };
  for (const s of [".side-actions .theme-toggle", ".side-actions .media-entry", ".side-actions .reset-entry", ".pane-head .toggle"]) {
    assert.equal(val(`:root[data-layout] ${s}`, "display"), "none", s);
  }
  for (const s of [".side-head", ".pane-head"]) {
    assert.equal(val(`:root[data-layout] ${s}`, "height"), "56px", s);
    assert.equal(val(`:root[data-layout] ${s}`, "flex-wrap"), "nowrap", s);
  }
});

test("shell_dialogs_are_bottom_sheets_in_phone_and_tablet", () => {
  const raw = readFileSync(new URL("../src/shell.css", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  const decl = (selector) => {
    const m = [...raw.matchAll(/([^{}]+)\{([^{}]*)\}/g)].find((r) => r[1].split(",").map((x) => x.trim()).includes(selector));
    return m ? m[2].replace(/\s+/g, " ").trim() : null;
  };
  assert.equal(decl(":root[data-layout] .overlay"), "align-items: flex-end; padding: 0;");
  assert.equal(decl(":root[data-layout] .dialog"), "max-width: none; border-radius: 16px 16px 0 0;");
  // The desktop rules stay as they are.
  assert.match(decl(".overlay"), /align-items: center;.*padding: 16px;/);
});

/** [selectors, decls] of every innermost rule of the phone and tablet section (comments removed). */
function sectionRules() {
  const raw = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  // Without the @media blocks: their rules apply only under their condition.
  const plain = raw.slice(raw.indexOf(MARKER)).replace(/\/\*[\s\S]*?\*\//g, "").replace(/@media[^{]*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}/g, "");
  return rulesOf(plain);
}

function rulesOf(css) {
  const plain = css.replace(/\/\*[\s\S]*?\*\//g, "");
  return [...plain.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map((m) => {
    const decls = new Map();
    for (const d of m[2].split(";")) {
      const i = d.indexOf(":");
      if (i > 0) decls.set(d.slice(0, i).trim(), d.slice(i + 1).trim());
    }
    return [m[1].trim().split(",").map((s) => s.trim()), decls];
  });
}

const valIn = (rules, selector, name) => {
  let v;
  for (const [sels, decls] of rules) if (sels.includes(selector) && decls.has(name)) v = decls.get(name);
  return v;
};

/** The body of the first `@media (prefers-reduced-motion: reduce) { … }` block of the section. */
function reducedMotionBlock() {
  const raw = readFileSync(new URL("../src/renderer/renderer.css", import.meta.url), "utf8");
  const section = raw.slice(raw.indexOf(MARKER)).replace(/\/\*[\s\S]*?\*\//g, "");
  const at = section.indexOf("@media (prefers-reduced-motion: reduce)");
  assert.ok(at >= 0, "a reduced-motion block in the section");
  const open = section.indexOf("{", at);
  let depth = 0;
  for (let i = open; i < section.length; i++) {
    if (section[i] === "{") depth++;
    else if (section[i] === "}" && --depth === 0) return section.slice(open + 1, i);
  }
  throw new Error("unclosed block");
}

test("phone_slide_honours_reduced_motion_and_tablet_side_width", () => {
  const rules = sectionRules();
  const P = ':root[data-layout="phone"]';
  const T = ':root[data-layout="tablet"]';
  // Phone: the list and the conversation are two full screens on top of each other.
  assert.equal(valIn(rules, `${P} .chats`, "position"), "relative");
  assert.equal(valIn(rules, `${P} .chats`, "flex-wrap"), "nowrap");
  for (const s of [".side", ".pane"]) {
    assert.equal(valIn(rules, `${P} ${s}`, "position"), "absolute", s);
    assert.equal(valIn(rules, `${P} ${s}`, "inset"), "0", s);
    assert.equal(valIn(rules, `${P} ${s}`, "max-width"), "none", s);
    assert.equal(valIn(rules, `${P} ${s}`, "min-width"), "0", s);
  }
  // The conversation slides in from the right.
  assert.equal(valIn(rules, `${P} .pane`, "transform"), "translateX(100%)");
  assert.equal(valIn(rules, `${P} .pane`, "visibility"), "hidden");
  assert.equal(valIn(rules, `${P} .pane`, "transition"), "transform 200ms ease-out, visibility 0s 200ms");
  assert.equal(valIn(rules, `${P} .chats[data-open] .pane`, "transform"), "none");
  assert.equal(valIn(rules, `${P} .chats[data-open] .pane`, "visibility"), "visible");
  assert.equal(valIn(rules, `${P} .chats[data-open] .pane`, "transition"), "transform 200ms ease-out");
  // Reduced motion: no slide, opening or closing (the open rule is the more specific one).
  const reduced = rulesOf(reducedMotionBlock());
  for (const s of [".pane", ".chats[data-open] .pane", ".chats[data-open] .side"]) {
    assert.equal(valIn(reduced, `${P} ${s}`, "transition"), "none", s);
  }
  // The conversation is opaque over the list, and the list is not painted under an open chat
  // once the slide is over (shown again at once on back).
  assert.equal(valIn(rules, `${P} .pane`, "background"), "var(--bg)");
  assert.equal(valIn(rules, `${P} .chats[data-open] .side`, "visibility"), "hidden");
  assert.equal(valIn(rules, `${P} .chats[data-open] .side`, "transition"), "visibility 0s 200ms");
  assert.equal(valIn(rules, `${P} .side`, "visibility"), undefined, "the closed list has no delay to show");
  // The off-screen conversation makes nothing scroll sideways.
  assert.equal(valIn(rules, `${P} .chats`, "overflow"), "hidden");
  // Tablet: two panes side by side, the list about 360 px (40% below 900 px).
  assert.equal(valIn(rules, `${T} .chats`, "flex-wrap"), "nowrap");
  assert.equal(valIn(rules, `${T} .side`, "flex"), "0 0 min(360px, 40%)");
  assert.equal(valIn(rules, `${T} .side`, "max-width"), "none");
  assert.equal(valIn(rules, `${T} .side`, "min-width"), "0");
  // The column is the whole list, its border-right included (exactly 360 px wide at 1024).
  assert.equal(valIn(rules, `${T} .side`, "box-sizing"), "border-box");
  assert.equal(valIn(rules, `${T} .pane`, "flex"), "1 1 0");
  // Phone paddings.
  assert.equal(valIn(rules, `${P} .messages`, "padding-left"), "12px");
  assert.equal(valIn(rules, `${P} .messages`, "padding-right"), "12px");
  assert.equal(valIn(rules, `${P} .composer`, "padding-left"), "12px");
  assert.equal(valIn(rules, `${P} .composer`, "padding-right"), "12px");
});

test("renderer_overlays_are_bottom_sheets_in_phone_and_tablet_and_the_viewer_stays_full_screen", () => {
  const rules = sectionRules();
  const L = ":root[data-layout]";
  for (const s of [".action-menu", ".react-picker", ".delete-confirm", ".media-dialog", ".emoji-overlay", ".overflow-menu", ".reactions-dialog"]) {
    assert.equal(valIn(rules, `${L} ${s}`, "align-items"), "flex-end", s);
    assert.equal(valIn(rules, `${L} ${s}`, "padding"), "0", s);
  }
  for (const s of [".action-box", ".react-box", ".delete-box", ".emoji-picker", ".reactions-box"]) {
    assert.equal(valIn(rules, `${L} ${s}`, "width"), "100%", s);
    assert.equal(valIn(rules, `${L} ${s}`, "max-width"), "none", s);
    assert.equal(valIn(rules, `${L} ${s}`, "border-radius"), "16px 16px 0 0", s);
  }
  assert.equal(valIn(rules, `${L} .media-box`, "width"), "100%");
  assert.equal(valIn(rules, `${L} .media-box`, "max-width"), "600px");
  assert.equal(valIn(rules, `${L} .media-box`, "border-radius"), "16px 16px 0 0");
  assert.ok(!rules.some(([sels]) => sels.some((s) => /\.viewer\b/.test(s))), "the viewer is not changed");
});

test("shell_frame_is_inset_by_the_safe_areas", () => {
  const rules = rulesOf(readFileSync(new URL("../src/shell.css", import.meta.url), "utf8"));
  const v = (name) => valIn(rules, "iframe.renderer", name);
  assert.equal(v("display"), "block");
  assert.equal(v("border"), "0");
  assert.equal(v("margin"),
    "env(safe-area-inset-top, 0px) env(safe-area-inset-right, 0px) env(safe-area-inset-bottom, 0px) env(safe-area-inset-left, 0px)");
  assert.equal(v("width"), "calc(100% - env(safe-area-inset-left, 0px) - env(safe-area-inset-right, 0px))");
  assert.equal(v("height"), "calc(100dvh - env(safe-area-inset-top, 0px) - env(safe-area-inset-bottom, 0px))");
  // A browser without dvh drops that declaration: today's 100vh height comes first.
  const raw = readFileSync(new URL("../src/shell.css", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  const body = /iframe\.renderer\s*\{([^}]*)\}/.exec(raw)[1];
  const heights = [...body.matchAll(/(?:^|;)\s*height:\s*([^;]+)/g)].map((m) => m[1].trim());
  assert.deepEqual(heights, [
    "calc(100vh - env(safe-area-inset-top, 0px) - env(safe-area-inset-bottom, 0px))",
    "calc(100dvh - env(safe-area-inset-top, 0px) - env(safe-area-inset-bottom, 0px))",
  ]);
});

test("mirror_matches_the_textarea_box", () => {
  // The textarea's glyphs are transparent over the mirror (text styles plan R5): both boxes lay
  // their text out alike, or the caret and selection drift from the drawn text.
  for (const p of ["padding", "font-size", "box-sizing", "white-space", "overflow-wrap", "letter-spacing", "border-radius"]) {
    assert.ok(prop(".composer textarea", p) !== undefined, `.composer textarea sets ${p}`);
    assert.equal(prop(".compose-mirror", p), prop(".composer textarea", p), p);
  }
  // The textarea's own box stays as before the mirror (fix round 1 ruling): its line height is
  // the inherited `normal`, no scrollbar gutter. The mirror takes the same line height, and main.ts
  // pads it by the textarea's scrollbar when one shows.
  assert.equal(prop(".composer textarea", "line-height"), undefined);
  assert.equal(prop(".composer textarea", "scrollbar-gutter"), undefined);
  assert.equal(prop(".compose-mirror", "scrollbar-gutter"), undefined);
  assert.equal(prop(".compose-mirror", "line-height"), "normal");
  // The same border width, transparent in the mirror (the textarea draws it).
  assert.equal(prop(".composer textarea", "border"), "1px solid var(--border-strong)");
  assert.equal(prop(".compose-mirror", "border"), "1px solid transparent");
  assert.equal(prop(".compose-mirror", "position"), "absolute");
  assert.equal(prop(".compose-mirror", "inset"), "0");
  assert.equal(prop(".compose-mirror", "background"), "var(--surface)", "the mirror holds the textarea's former background");
  assert.equal(prop(".compose-input", "position"), "relative");
  assert.equal(prop(".compose-input", "flex"), "1");
  assert.equal(prop(".compose-input", "min-width"), "0", "shrinks as the bare textarea did (else the phone composer wraps)");
  assert.equal(prop(".composer textarea", "color"), "transparent");
  assert.equal(prop(".composer textarea", "caret-color"), "var(--text)");
  assert.equal(prop(".composer textarea", "background"), "transparent");
  assert.equal(prop(".composer textarea", "position"), "relative");
  assert.equal(prop(".composer textarea::placeholder", "color"), "var(--muted)");
  assert.equal(prop(".composer textarea::selection", "color"), "transparent");
  assert.equal(prop(".composer textarea::selection", "background"), "var(--draft-selection)", "see-through (an opaque one hides the text)");
  assert.equal(prop(".draft-spoiler", "background"), "var(--draft-spoiler)");
  // A mention in the mirror keeps its characters' widths (no padding, no bidi isolate).
  assert.equal(prop(".compose-mirror .mention", "padding"), "0");
  assert.equal(prop(".compose-mirror .mention", "unicode-bidi"), "normal");
  // The neutral looks keep each character's advance width (R5).
  assert.equal(prop(".draft-bold-n", "-webkit-text-stroke"), "0.035em currentColor");
  assert.equal(prop(".draft-italic-n", "text-decoration"), "underline dotted");
  assert.equal(prop(".draft-mono-n", "background"), "var(--subtle)");
  for (const s of [".draft-bold-n", ".draft-italic-n", ".draft-mono-n", ".draft-strike", ".draft-spoiler"]) {
    for (const p of ["font-weight", "font-style", "font-family", "font-size", "letter-spacing", "padding", "margin", "border"]) {
      assert.equal(prop(s, p), undefined, `${s} changes no width (${p})`);
    }
  }
});

test("every_spoiler_cover_is_lifted_when_revealed", () => {
  // A hidden spoiler is a cover of sparkle dots; once revealed its text must sit on the bubble
  // itself. Every rule that paints a cover on a spoiler (a background, its colour or its dot
  // layers, the dots' colours, or a ::before/::after dot layer) needs a `.revealed` rule at least
  // as specific that lifts it (an outgoing bubble's cover once outranked `.spoiler.revealed`:
  // white text on a light cover).
  const rules = rulesOf(CSS);
  const PAINT = ["background", "background-color", "background-image", "--sp-dot", "--sp-dot-2", "content"];
  const covers = [];
  for (const [sels, decls] of rules) {
    if (!PAINT.some((p) => decls.has(p) && decls.get(p) !== "none")) continue;
    for (const s of sels) if (/\.spoiler\b/.test(s) && !s.includes(".revealed")) covers.push(s);
  }
  for (const s of [".spoiler::before", ".spoiler::after", ".msg.out .spoiler"]) assert.ok(covers.includes(s), `${s} is checked`);
  for (const s of covers) {
    const revealed = s.replace(/\.spoiler\b/, ".spoiler.revealed");
    if (/::(before|after)$/.test(s)) assert.equal(valIn(rules, revealed, "content"), "none", `${revealed} removes the dot layer`);
    else assert.equal(valIn(rules, revealed, "background"), "none", `${revealed} lifts the cover`);
  }
});

// Hidden spoilers sparkle like Signal-Android (SpoilerPaint.kt: layers of 1.5 dp round dots in the
// text colour, drifting at up to 16 dp/s and respawning every 0.35-1.1 s). Compositor only: the
// dots are painted once on two oversized pseudo-elements, clipped by the spoiler, which drift by
// `transform` (a whole tile per loop) while the second blinks by `opacity` 0/1; no animation of
// the spoiler itself, of a background or of a custom property (those recalc style every frame).
test("hidden_spoiler_dots_drift_on_the_compositor", () => {
  const rules = rulesOf(CSS);
  const own = (sel, p) => rules.find(([s, d]) => s.includes(sel) && d.has(p) && !s.some((x) => x.includes("revealed")))?.[1].get(p);
  assert.equal(own(".spoiler", "position"), "relative");
  assert.equal(own(".spoiler", "overflow"), "hidden", "the spoiler clips its dot layers");
  assert.equal(own(".spoiler", "background-image"), undefined, "no dots painted on the spoiler itself");
  assert.equal(own(".spoiler", "animation"), undefined, "the spoiler itself does not animate");
  assert.ok(!/@property/.test(CSS), "no registered (main-thread animated) properties");
  const tiles = {};
  for (const pe of ["::before", "::after"]) {
    const sel = ".spoiler" + pe;
    assert.equal(own(sel, "content"), '""');
    assert.equal(own(sel, "position"), "absolute");
    const img = own(sel, "background-image") ?? "";
    const dots = img.split(/(?=radial-gradient\()/).filter((x) => x.trim());
    assert.ok(dots.length >= 10, `${sel}: ten dots or more per tile: ${dots.length}`);
    for (const g of dots) assert.match(g, /^radial-gradient\(circle at \d+px \d+px, var\(--sp-dot(-2)?\) 0\.9px, transparent 1\.35px\),?\s*$/, `${sel}: a dot in a dot colour: ${g}`);
    const size = own(sel, "background-size") ?? "";
    assert.match(size, /^\d+px \d+px$/, `${sel}: one tile for all its dots`);
    tiles[pe] = size.split(" ").map((x) => parseInt(x));
  }
  // Density stays nearly constant while the blinking layer is off: the always-on ::before holds
  // most dots, on a 128 px wide tile taller than a line (the longest spoilers, w8 at about 150 px,
  // repeat only a small part of it); ::after (which blinks) holds a minority.
  const count = (pe) => (own(".spoiler" + pe, "background-image") ?? "").split("radial-gradient(").length - 1;
  const dens = (pe) => count(pe) / (tiles[pe][0] * tiles[pe][1]);
  assert.ok(tiles["::before"][0] >= 128 && tiles["::before"][1] >= 32, `the always-on tile is large: ${tiles["::before"]}`);
  assert.ok(dens("::before") >= 2 * dens("::after"), `the blinking layer is a minority: ${dens("::before")} vs ${dens("::after")}`);
  assert.ok(dens("::before") >= 0.02, `the always-on layer alone is dense: ${dens("::before")}`);
  const both = own(".spoiler::before", "inset") ?? own(".spoiler::after", "inset");
  const [iy, ix] = (both ?? "").split(" ").map((x) => -parseInt(x));
  const kf = (n) => new RegExp(`@keyframes ${n} \\{([\\s\\S]*?\\})\\s*\\}`).exec(CSS)?.[1] ?? "";
  const anims = {};
  for (const pe of ["::before", "::after"]) {
    const a = own(".spoiler" + pe, "animation") ?? "";
    anims[pe] = a;
    const drift = /(sp-drift-[a-z])\b/.exec(a)?.[1];
    assert.ok(drift, `.spoiler${pe} drifts: ${a}`);
    const m = /transform: translate\((-?\d+)px, (-?\d+)px\)/.exec(kf(drift));
    assert.ok(m, `${drift} moves by transform only`);
    assert.ok(!/background|--|width|height|left|top/.test(kf(drift)), `${drift} animates nothing but transform`);
    const [dx, dy] = [Math.abs(+m[1]), Math.abs(+m[2])];
    assert.equal(dx, tiles[pe][0], `${drift}: a whole tile across (seamless)`);
    assert.equal(dy, tiles[pe][1], `${drift}: a whole tile down (seamless)`);
    assert.ok(ix >= dx && iy >= dy, `the layer is oversized by at least its drift (${ix}x${iy} >= ${dx}x${dy})`);
  }
  const blink = /(sp-blink)\b/.exec(anims["::after"])?.[1];
  assert.ok(blink, "the second layer blinks");
  const ops = [...kf("sp-blink").matchAll(/opacity: ([^;]+);/g)].map((m) => m[1]);
  assert.ok(ops.length >= 1 && ops.every((v) => v === "0" || v === "1"), `blink is on/off only: ${ops}`);
  assert.match(anims["::after"], /sp-blink [0-9.]+s steps\(1(, end)?\)/, "jumps, never a half-faded dot");
  assert.ok(!/opacity|color|filter|--/.test(kf("sp-blink").replace(/opacity: [01];/g, "")), "blink touches nothing else");
});

test("reduced_motion_keeps_spoiler_dots_still", () => {
  const plain = CSS.replace(/\/\*[\s\S]*?\*\//g, "");
  assert.match(plain, /@media \(prefers-reduced-motion: reduce\) \{\s*\.spoiler::before, \.spoiler::after \{ animation: none; \}\s*\}/);
});

test("call_bar_uses_desktops_geometry_and_androids_card_on_phone", () => {
  // Desktop's IncomingCallBar (IncomingCallBar.scss L7-184, plan R14).
  assert.equal(prop(".call-bar", "position"), "fixed");
  assert.equal(prop(".call-bar", "top"), "22px");
  assert.equal(prop(".call-bar", "justify-content"), "center", "centred");
  assert.equal(prop(".call-bar-inner", "max-width"), "600px");
  assert.equal(prop(".call-bar-inner", "height"), "70px");
  assert.equal(prop(".call-bar-inner", "border-radius"), "8px");
  assert.equal(prop(".call-bar-inner", "background"), "#3b3b3b");
  assert.equal(prop(".call-bar-inner", "color"), "#fff");
  const anims = RULES.filter(([sels, d]) => sels.includes(".call-bar-inner") && d.has("animation")).map(([, d]) => d.get("animation"));
  assert.match(anims[0] ?? "", /^call-bar-in \.2s /, "the 0.2 s slide-in");
  assert.deepEqual(anims.slice(1), ["none"], "none under reduced motion (the only other rule)");
  assert.equal(prop(".call-bar .call-av", "width"), "48px");
  assert.equal(prop(".call-bar .call-av", "height"), "48px");
  assert.equal(prop(".call-title", "font-weight"), "700");
  assert.equal(prop(".call-decline", "width"), "40px");
  assert.equal(prop(".call-decline", "height"), "40px");
  assert.equal(prop(".call-decline", "border-radius"), "50%");
  assert.equal(prop(".call-decline", "background"), "#f44336");
  assert.equal(prop(".call-decline-label", "display"), "none", "desktop: the icon alone");
  // No slide under reduced motion.
  const reduced = [...CSS.matchAll(/@media \(prefers-reduced-motion: reduce\) \{([^{}]*\{[^{}]*\})+\s*\}/g)].map((m) => m[0]).join("\n");
  assert.match(reduced, /\.call-bar-inner \{ animation: none; \}/);
  // Tablet: the same look with 48 px touch targets.
  assert.equal(prop(':root[data-layout="tablet"] .call-decline', "width"), "48px");
  assert.equal(prop(':root[data-layout="tablet"] .call-decline', "height"), "48px");
  // Phone: Android's heads-up card, 8 px inset, full width, the Decline labelled.
  assert.equal(prop(':root[data-layout="phone"] .call-bar', "top"), "8px");
  assert.equal(prop(':root[data-layout="phone"] .call-bar', "padding"), "0 8px");
  assert.equal(prop(':root[data-layout="phone"] .call-bar-inner', "max-width"), "none");
  assert.equal(prop(':root[data-layout="phone"] .call-bar-inner', "width"), "100%");
  assert.equal(prop(':root[data-layout="phone"] .call-decline-label', "display"), "inline");
  assert.equal(prop(':root[data-layout="phone"] .call-decline', "height"), "48px");
  // Nothing of the bar is sized by the viewport (renderer_sizes_nothing_by_the_viewport covers vh).
  const viewport = RULES.filter(([sels]) => sels.some((s) => /call-/.test(s)))
    .filter(([, d]) => [...d.values()].some((v) => /\d(\.\d+)?[sld]?v(h|w|min|max)\b/.test(v)));
  assert.deepEqual(viewport, []);
});

test("the_phone_card_has_its_close_control_and_desktop_none", () => {
  // Final review M5: the close control shows on phone only (Desktop and tablet are unchanged),
  // with a 48 px touch target; the card takes vertical swipes itself (no page scroll under it).
  assert.equal(prop(".call-dismiss", "display"), "none", "desktop and tablet: no close control");
  assert.equal(prop(':root[data-layout="phone"] .call-dismiss', "display"), "flex");
  assert.equal(prop(':root[data-layout="phone"] .call-dismiss', "width"), "48px");
  assert.equal(prop(':root[data-layout="phone"] .call-dismiss', "height"), "48px");
  assert.equal(prop(':root[data-layout="phone"] .call-bar-inner', "touch-action"), "pan-x");
  assert.equal(prop(':root[data-layout="tablet"] .call-dismiss', "display"), undefined);
  // The title and call text keep clear of it (it sits over the card's top right corner).
  assert.equal(prop(':root[data-layout="phone"] .call-body', "padding-right"), "32px");
});

test("the_phone_decline_toast_sits_above_the_footer", () => {
  // Final review M6: the trusted release line (.side-foot) is never covered, not even partly.
  // Its height: two paddings, one line (at most 1.5 x its font size) and its border.
  const pad = Number.parseFloat(prop(".side-foot", "padding"));
  const font = Number.parseFloat(prop(".side-foot", "font-size"));
  const footer = 2 * pad + 1.5 * font + 1;
  const bottom = Number.parseFloat(prop(':root[data-layout="phone"] .call-status', "bottom"));
  assert.ok(bottom >= footer + 8, `phone toast bottom ${bottom}px >= footer ${footer}px + 8px`);
  assert.equal(prop(".call-status", "bottom"), "24px", "desktop and tablet are unchanged");
});

test("call_bar_stacks_and_reads_like_desktop", () => {
  // Fix round 1 (M3): Desktop's $z-index-calling (101) is below its modal host (102) and context
  // menu (125): every renderer overlay (modals, sheets, menus at z-index 100+) covers the bar.
  const bar = Number(prop(".call-bar", "z-index"));
  const overlays = RULES.filter(([sels, d]) => d.get("position") === "fixed" && d.has("z-index") &&
    !sels.some((x) => x.includes("call-"))).map(([sels, d]) => [sels.join(","), Number(d.get("z-index"))]);
  assert.ok(overlays.length >= 5, "the overlays are found");
  for (const [sel, z] of overlays) assert.ok(z > bar, `${sel} (${z}) covers the bar (${bar})`);
  // M4: Desktop's call text: white, wrapping to 2 lines (IncomingCallBar.scss L60-68); the
  // slide-in from 100 px above (L174-183); a 24 px Decline glyph (L165-168).
  assert.equal(prop(".call-text", "color"), "#fff");
  assert.equal(prop(".call-text", "-webkit-line-clamp"), "2");
  assert.equal(prop(".call-text", "display"), "-webkit-box");
  assert.equal(prop(".call-text", "-webkit-box-orient"), "vertical");
  assert.notEqual(prop(".call-text", "white-space"), "nowrap");
  assert.match(CSS, /@keyframes call-bar-in \{\s*from \{ transform: translateY\(-100px\);/);
  assert.equal(prop(".call-decline > svg", "width"), "24px");
  assert.equal(prop(".call-decline > svg", "height"), "24px");
});

test("row_menu_css_has_both_looks", () => {
  // Desktop's context menu (and tablet's): a transparent full-window layer that catches the
  // outside click, the box at --x / --y (main.ts openRowMenu, CSSOM only).
  assert.equal(prop(".row-menu", "position"), "fixed");
  assert.equal(prop(".row-menu", "inset"), "0");
  assert.equal(prop(".row-menu", "background"), undefined, "a context menu dims nothing (no backdrop)");
  assert.equal(prop(".row-menu .action-box", "position"), "fixed");
  assert.equal(prop(".row-menu .action-box", "left"), "var(--x, 0px)");
  assert.equal(prop(".row-menu .action-box", "top"), "var(--y, 0px)");
  const rules = sectionRules();
  // Tablet keeps the desktop box (the section's bottom-sheet .action-box rule would widen it).
  assert.equal(valIn(rules, ":root[data-layout] .row-menu .action-box", "width"), "auto");
  assert.equal(valIn(rules, ":root[data-layout] .row-menu .action-box", "border-radius"), prop(".row-menu .action-box", "border-radius"));
  // The phone: Android's SignalContextMenu (signal_context_menu.xml minWidth 200dp, corner radius
  // 18dp; signal_context_menu_item.xml padding 16/13dp, 24dp icon, 16dp gap, BodyLarge).
  const P = ':root[data-layout="phone"] .row-menu';
  assert.equal(valIn(rules, `${P} .action-box`, "min-width"), "200px");
  assert.equal(valIn(rules, `${P} .action-box`, "border-radius"), "18px");
  assert.equal(valIn(rules, `${P} .action-item`, "padding"), "13px 16px");
  assert.equal(valIn(rules, `${P} .action-item`, "gap"), "16px");
  assert.equal(valIn(rules, `${P} .action-item`, "font-size"), "16px");
  assert.ok(parseFloat(valIn(rules, `${P} .action-item`, "min-height")) >= 48, "Android's 48 dp touch target");
  assert.equal(valIn(rules, `${P} .action-item > svg`, "width"), "24px");
  assert.equal(valIn(rules, `${P} .action-item > svg`, "height"), "24px");
  // Raised above the list (Desktop's menu shadow; Android's signal_colorSurface2 and elevation 20):
  // the palette's menu surface and shadow, on desktop and tablet and on the phone.
  assert.equal(prop(".row-menu .action-box", "background"), "var(--menu-surface)");
  assert.equal(prop(".row-menu .action-box", "box-shadow"), "var(--menu-shadow)");
  assert.equal(prop(".row-menu .action-item", "background"), "var(--menu-surface)");
  assert.equal(valIn(rules, `${P} .action-box`, "background"), "var(--menu-surface)");
  assert.equal(valIn(rules, `${P} .action-box`, "box-shadow"), "var(--menu-shadow)");
  // Desktop's menu item symbol: 16 px (AxoBaseMenu.ItemSymbol), before the label.
  assert.equal(prop(".action-item > svg", "width"), "16px");
  assert.equal(prop(".action-item > svg", "height"), "16px");
  assert.equal(prop(".action-item:has(> svg)", "display"), "flex");
  // The phone's row is drawn selected while its popup shows (Android's setSelected).
  assert.equal(valIn(rules, ':root[data-layout="phone"] .conv[data-menu-open]', "background"), "var(--subtle)");
  // Theme variables only: no colour literal in any row-menu rule.
  const all = [...RULES, ...rules].filter(([sels]) => sels.some((s) => s.includes(".row-menu")));
  assert.ok(all.length >= 5, "the rules are there");
  for (const [sels, decls] of all) {
    for (const [k, v] of decls) {
      assert.doesNotMatch(v, /#[0-9a-f]{3,8}\b|rgba?\(|hsla?\(/i, `${sels.join(",")} ${k}`);
      if (/^(color|background|background-color|border|border-color|outline|box-shadow)$/.test(k)) {
        assert.match(v, /var\(--|^(transparent|none|0|inherit)$/, `${sels.join(",")} ${k}: ${v}`);
      }
    }
  }
});
