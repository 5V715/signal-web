// SPDX-License-Identifier: AGPL-3.0-only
// The built renderer in real headless Chrome: mounted like the shell does (sandboxed srcdoc
// iframe.renderer, port handed over), on the chats screen with a chat of 60 messages (every
// third with a reaction chip, whose accessible name is a visually hidden .vh) open. Neither the
// renderer document nor the shell page may be taller than the window, for a CI build (with the
// build banner) and a release, on desktop (wide and the stacked 800 px), a phone (380 px, touch)
// and a tablet (1024 px, touch) ("I can scroll below the UI"). The layout is the shell's:
// ui/build/nav.js layoutOf on the top page's own media queries, posted before "release".
// Needs ui/build (scripts/bundle.sh builds it, or `npm run --prefix ui build`) and Chrome
// (CHROME_BIN, else google-chrome / chromium on PATH), so it only runs with BUNDLE_E2E=1
// (CI: wasm job, the runner image's Chrome). LAYOUT_TRACE=1 logs its progress.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { browser, findChrome, sleep } from "./chrome.mjs";

const ROOT = new URL("../../", import.meta.url).pathname;
const BUILD = join(ROOT, "ui", "build");
const skip = process.env.BUNDLE_E2E === "1" ? false : "set BUNDLE_E2E=1 (needs ui/build and Chrome)";

const trace = (...a) => { if (process.env.LAYOUT_TRACE) console.error("[layout]", ...a); };

/** The built srcdoc and shell.css. bundle.test.mjs may be rebuilding ui/build meanwhile: wait. */
async function readBuild() {
  for (let i = 0; i < 120; i++) {
    try {
      const js = readFileSync(join(BUILD, "renderer-bundle.js"), "utf8");
      const m = /export const RENDERER_SRCDOC = ("(?:[^"\\]|\\.)*");/.exec(js);
      const css = readFileSync(join(BUILD, "shell.css"), "utf8");
      if (m) return { srcdoc: JSON.parse(m[1]), css };
    } catch { /* not there (yet) */ }
    await sleep(1000);
  }
  throw new Error("ui/build/renderer-bundle.js and shell.css not found: run npm run --prefix ui build");
}

/** The shell's mountRenderer, minus Trusted Types: the srcdoc in a sandboxed iframe, a port. */
function page(srcdoc, css) {
  assert.ok(!/<\/style/i.test(css), "shell.css closes its <style>");
  const sd = JSON.stringify(srcdoc).replace(/</g, "\\u003c");
  // The shell's viewport (INDEX_APP): with mobile emulation a page without one gets 980 px.
  return `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover, interactive-widget=resizes-content"><style>${css}</style></head><body><script>
const f = document.createElement("iframe");
f.setAttribute("sandbox", "allow-scripts");
f.className = "renderer";
const ch = new MessageChannel();
window.P = ch.port1;
f.addEventListener("load", () => { f.contentWindow.postMessage({ t: "port" }, "*", [ch.port2]); window.ready = 1; }, { once: true });
f.srcdoc = ${sd};
document.body.appendChild(f);
</script></body></html>`;
}

const CONVS = Array.from({ length: 30 }, (_, i) => ({ id: "c" + i, kind: "direct", title: "Chat " + i, lastTs: i, unread: 0, autoKeep: false }));
const MSGS = Array.from({ length: 60 }, (_, i) => ({
  id: "m" + i, convId: "c29", sender: "a", ts: 1e12 + i * 1000, body: "message " + i, outgoing: i % 2 === 0,
  status: "read", attachments: [],
  ...(i % 3 === 0 ? { reactions: { chips: [{ emoji: "👍", count: 2, mine: true }], by: [{ name: "You", emoji: "👍", group: 0 }, { name: "B", emoji: "👍", group: 0 }], tabs: [0] } } : {}),
}));
/** ui/build/nav.js, the shell's layout queries (bundle.test.mjs may be rebuilding ui/build). */
async function importNav() {
  for (let i = 0; ; i++) {
    try {
      // A fresh URL per try: a failed import is not retried under the same one.
      return await import(new URL("file://" + join(BUILD, "nav.js")).href + "?try=" + i);
    } catch (e) {
      if (i >= 120) throw e;
      await sleep(1000);
    }
  }
}

/** The layout the shell computes for the top page: layoutOf over its window's matchMedia. */
async function shellLayout(b, nav) {
  const queries = [nav.PHONE_QUERY, nav.TABLET_QUERY, nav.COARSE_QUERY];
  const m = await b.ev(`Object.fromEntries(${JSON.stringify(queries)}.map((q) => [q, matchMedia(q).matches]))`);
  return { coarse: m[nav.COARSE_QUERY], ...nav.layoutOf((q) => {
    assert.ok(Object.hasOwn(m, q), `layoutOf asked an unknown query ${q}`);
    return m[q];
  }) };
}

// Desktop as today (1600 side by side, 800 the stacked layout), a phone and a tablet with touch.
const CASES = [
  { width: 1600, height: 775, touch: false, mode: "desktop" },
  { width: 800, height: 775, touch: false, mode: "desktop" },
  { width: 380, height: 775, touch: true, mode: "phone" },
  { width: 1024, height: 768, touch: true, mode: "tablet" },
];
/** In the renderer: the geometry of the chats screen with a chat open. */
const PANES = `(() => {
  const r = (n) => { const b = n.getBoundingClientRect(); return { left: b.left, top: b.top, right: b.right, bottom: b.bottom, width: b.width }; };
  const side = document.querySelector(".side"), pane = document.querySelector(".pane"), back = document.querySelector(".nav-back");
  const shown = (n) => !!n && getComputedStyle(n).display !== "none" && getComputedStyle(n).visibility !== "hidden" && n.getBoundingClientRect().width > 0;
  // A ⋮ is drawn unless hidden itself (the list's is under the covered list in phone).
  const drawn = (n) => !n.hidden && getComputedStyle(n).display !== "none";
  const chats = document.querySelector(".chats");
  return { iw: innerWidth, cw: chats.clientWidth, side: r(side), pane: r(pane), sideInert: side.inert, open: chats.hasAttribute("data-open"),
    back: shown(back), overflow: [...document.querySelectorAll(".overflow")].map(drawn), layout: document.documentElement.dataset.layout ?? null };
})()`;
const SIZE = `(() => { const s = document.scrollingElement; scrollTo(0, 1e6); return { sh: s.scrollHeight, ih: innerHeight, st: s.scrollTop }; })()`;

test("renderer_and_shell_are_never_taller_than_the_window", { skip, timeout: 360000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srcdoc, css } = await readBuild();
  const html = page(srcdoc, css);
  const srv = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html; charset=utf-8" }); r.end(html); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  let b = null;
  const failures = [];
  try {
    trace("build read");
    const nav = await importNav();
    b = await browser(chrome, "layout-e2e-");
    trace("browser up");
    for (const channel of ["ci-ephemeral", "release"]) {
      for (const { width, height, touch, mode } of CASES) {
        const label = `${channel} ${width}x${height}${touch ? " touch" : ""}`;
        await b.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: touch && width === 380 }, b.sessionId);
        await b.send("Emulation.setTouchEmulationEnabled", touch ? { enabled: true, maxTouchPoints: 5 } : { enabled: false }, b.sessionId);
        b.resetChild();
        await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
        for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
        assert.ok(b.hasChild(), `${label}: renderer frame not attached (out-of-process sandboxed iframe expected)`);
        trace(label, "loaded");
        const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
        // As the shell: its own window's queries decide the layout, posted before "release".
        const shell = await shellLayout(b, nav);
        assert.equal(shell.coarse, touch, `${label}: matchMedia(COARSE_QUERY) in the top page`);
        assert.deepEqual({ mode: shell.mode, touch: shell.touch }, { mode, touch }, `${label}: layoutOf`);
        await post({ t: "layout", mode: shell.mode, touch: shell.touch });
        await post({ t: "release", version: 0, channel, signer: "ab".repeat(32) });
        // A CI install that refused another build: the banner carries its "Load new build" button.
        if (channel === "ci-ephemeral") await post({ t: "buildRefused", kind: "mismatch", channel: "ci-ephemeral", signer: "cd".repeat(32) });
        await post({ t: "screen", screen: "chats" });
        await post({ t: "conversations", items: CONVS, complete: true });
        for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".conv")`, true); i++) await sleep(50);
        trace(label, "list");
        await b.ev(`document.querySelector(".conv").click()`, true);
        await sleep(100);
        await post({ t: "messages", convId: "c29", items: MSGS, append: true, first: true });
        for (let i = 0; i < 100 && await b.ev(`document.querySelectorAll(".messages .reactions").length`, true) < 20; i++) await sleep(50);
        const shown = await b.ev(`({ banner: !document.querySelector(".build-banner").hidden, reactions: document.querySelectorAll(".messages .reactions").length })`, true);
        assert.equal(shown.reactions, 20, `${label}: the chat with reactions is open`);
        assert.equal(shown.banner, channel === "ci-ephemeral", `${label}: build banner shown exactly for a CI build`);
        const load = await b.ev(`(() => { const n = document.querySelector(".build-banner .build-load"); return n ? n.getBoundingClientRect().height : null; })()`, true);
        if (channel === "ci-ephemeral") {
          assert.ok(load !== null, `${label}: the CI mismatch banner has its Load new build button`);
          assert.ok(load >= 44, `${label}: Load new build is a 44 px target (${load})`);
        } else {
          assert.equal(load, null, `${label}: no Load new build on a release install`);
        }
        // Phone: the 200 ms slide in, and the list inert under it (polled: CI runs Chromes in parallel).
        let g = await b.ev(PANES, true);
        for (const end = Date.now() + 5000; mode === "phone" && !(g.sideInert && g.pane.left === 0) && Date.now() < end;) {
          await sleep(50);
          g = await b.ev(PANES, true);
        }
        trace(label, JSON.stringify(g));
        const near = (a, e) => Math.abs(a - e) <= 1;
        if (g.layout !== (mode === "desktop" ? null : mode)) failures.push(`${label}: data-layout ${g.layout}`);
        if (!g.open) failures.push(`${label}: .chats has no data-open with a chat open`);
        if (mode === "phone") {
          if (g.pane.width !== g.iw || g.pane.left !== 0) failures.push(`${label}: .pane ${JSON.stringify(g.pane)} does not cover the width ${g.iw}`);
          if (!g.sideInert) failures.push(`${label}: .side is not inert under the open chat`);
          if (!g.back) failures.push(`${label}: .nav-back is not shown`);
        } else if (mode === "tablet") {
          // The whole list column, its border included (min(360px, 40%) at 1024 px).
          if (g.side.width !== 360) failures.push(`${label}: .side width ${g.side.width}, not 360`);
          if (!near(g.pane.left, g.side.right) || !near(g.pane.right, g.iw) || !near(g.pane.top, g.side.top)) {
            failures.push(`${label}: .pane ${JSON.stringify(g.pane)} does not take the rest beside .side ${JSON.stringify(g.side)}`);
          }
          if (g.sideInert || g.back) failures.push(`${label}: tablet has no inert list and no back button`);
        } else {
          if (g.sideInert || g.back) failures.push(`${label}: desktop has no inert list and no back button`);
          // Only the chat header's "More Info" (pin from web Task 5); the list's ⋮ stays hidden.
          if (g.overflow.length !== 2 || g.overflow[0] || !g.overflow[1]) failures.push(`${label}: desktop ⋮ buttons ${JSON.stringify(g.overflow)}, expected only the chat's`);
          // 800: today's stacked layout (the conversation wraps under the list, the full width of
          // the chats screen, which then scrolls); 1600: side by side.
          const stacked = g.pane.top >= g.side.bottom - 1 && near(g.pane.left, 0) && near(g.pane.width, g.cw);
          if (stacked !== (width === 800)) failures.push(`${label}: stacked ${stacked}: .side ${JSON.stringify(g.side)} .pane ${JSON.stringify(g.pane)}`);
        }
        if (mode !== "desktop" && g.overflow.length !== 2) failures.push(`${label}: ${g.overflow.length} \u22ee buttons, expected the list's and the chat's`);
        if (mode !== "desktop" && !g.overflow.every(Boolean)) failures.push(`${label}: a \u22ee button is not drawn in ${mode}`);
        const renderer = await b.ev(SIZE, true);
        const top = await b.ev(SIZE);
        if (renderer.sh !== renderer.ih) failures.push(`${label}: renderer scrollHeight ${renderer.sh} != innerHeight ${renderer.ih}`);
        if (top.sh !== top.ih) failures.push(`${label}: shell scrollHeight ${top.sh} != innerHeight ${top.ih}`);
      }
    }
  } finally {
    await b?.close();
    srv.close();
  }
  assert.deepEqual(failures, []);
});


// The phone layout as the shell posts it on a phone-sized window (380 x 775, layout phone + touch): the list
// alone does not scroll sideways; an open chat covers the window, opaque, the list not shown;
// back shows the list again. A screenshot of the open chat goes to $LAYOUT_SHOT (if set).
test("phone_layout_shows_one_screen_and_nothing_scrolls_sideways", { skip, timeout: 120000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srcdoc, css } = await readBuild();
  const html = page(srcdoc, css);
  const srv = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html; charset=utf-8" }); r.end(html); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  let b = null;
  try {
    b = await browser(chrome, "layout-e2e-");
    await b.send("Emulation.setDeviceMetricsOverride", { width: 380, height: 775, deviceScaleFactor: 1, mobile: false }, b.sessionId);
    b.resetChild();
    await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
    for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
    assert.ok(b.hasChild(), "renderer frame not attached");
    const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
    await post({ t: "layout", mode: "phone", touch: true });
    await post({ t: "release", version: 0, channel: "release", signer: "ab".repeat(32) });
    await post({ t: "screen", screen: "chats" });
    await post({ t: "conversations", items: CONVS, complete: true });
    for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".conv")`, true); i++) await sleep(50);
    const geom = `(() => {
      const app = document.querySelector(".app"), pane = document.querySelector(".pane"), side = document.querySelector(".side");
      const p = pane.getBoundingClientRect();
      const at = document.elementFromPoint(innerWidth / 2, innerHeight / 2);
      return { sw: app.scrollWidth, cw: app.clientWidth, iw: innerWidth, ih: innerHeight,
        pane: [p.left, p.top, p.width, p.height], paneVis: getComputedStyle(pane).visibility,
        paneBg: getComputedStyle(pane).backgroundColor, sideVis: getComputedStyle(side).visibility,
        centreInPane: pane.contains(at), centreInSide: side.contains(at) };
    })()`;
    const list = await b.ev(geom, true);
    assert.equal(list.sw, list.cw, "the chat list does not scroll sideways");
    assert.equal(list.paneVis, "hidden", "no chat: the conversation screen is hidden");
    assert.equal(list.centreInSide, true, "the list is shown");
    await b.ev(`document.querySelector(".conv").click()`, true);
    await post({ t: "messages", convId: "c29", items: MSGS, append: true, first: true });
    await sleep(500); // the 200 ms slide, and the list hidden after it
    const open = await b.ev(geom, true);
    assert.deepEqual(open.pane, [0, 0, open.iw, open.ih], "the conversation covers the window");
    assert.equal(open.paneVis, "visible");
    assert.notEqual(open.paneBg, "rgba(0, 0, 0, 0)", "the conversation is opaque");
    assert.equal(open.sideVis, "hidden", "the list is not shown under it");
    assert.equal(open.centreInPane, true);
    assert.equal(open.sw, open.cw, "an open chat does not scroll sideways");
    if (process.env.LAYOUT_SHOT) {
      const shot = await b.send("Page.captureScreenshot", { format: "png" }, b.sessionId);
      writeFileSync(process.env.LAYOUT_SHOT, Buffer.from(shot.data, "base64"));
    }
    // Mid-slide (the 200 ms slide-out): the closed chat is still painted, not the placeholder.
    const mid = await b.ev(`(() => {
      document.querySelector(".nav-back").click();
      return new Promise((res) => setTimeout(() => res({
        head: !!document.querySelector(".pane .pane-head"), empty: !!document.querySelector(".pane .empty"),
        vis: getComputedStyle(document.querySelector(".pane")).visibility }), 80));
    })()`, true);
    assert.deepEqual(mid, { head: true, empty: false, vis: "visible" }, "the chat slides out");
    await sleep(500);
    const after = await b.ev(`({ head: !!document.querySelector(".pane .pane-head"), empty: !!document.querySelector(".pane .empty") })`, true);
    assert.deepEqual(after, { head: false, empty: true }, "torn down after the slide");
    const back = await b.ev(geom, true);
    assert.equal(back.paneVis, "hidden", "back: the conversation screen is hidden");
    assert.equal(back.sideVis, "visible");
    assert.equal(back.centreInSide, true, "back: the list is shown");
    assert.equal(back.sw, back.cw);
  } finally {
    await b?.close();
    srv.close();
  }
});

// Touch gestures in real Chrome (Task 4), 380 x 775, layout phone + touch, touch emulation with
// Input.dispatchTouchEvent: a long press opens the action sheet and it stays open after the
// release, whose click Chrome sends to the sheet's backdrop right then (so a backdrop click right
// after the release leaves it open), while a later tap on the backdrop closes it; a real vertical scroll that starts on a message gets pointercancel and opens no
// sheet, even held past the long-press time; a swipe right starts a reply.
test("touch_long_press_sheet_scroll_and_swipe", { skip, timeout: 120000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srcdoc, css } = await readBuild();
  const html = page(srcdoc, css);
  const srv = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html; charset=utf-8" }); r.end(html); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  let b = null;
  try {
    b = await browser(chrome, "layout-e2e-");
    await b.send("Emulation.setDeviceMetricsOverride", { width: 380, height: 775, deviceScaleFactor: 1, mobile: false }, b.sessionId);
    await b.send("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 }, b.sessionId);
    b.resetChild();
    await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
    for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
    assert.ok(b.hasChild(), "renderer frame not attached");
    const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
    await post({ t: "layout", mode: "phone", touch: true });
    await post({ t: "release", version: 0, channel: "release", signer: "ab".repeat(32) });
    await post({ t: "screen", screen: "chats" });
    await post({ t: "conversations", items: CONVS, complete: true });
    for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".conv")`, true); i++) await sleep(50);
    await b.ev(`document.querySelector(".conv").click()`, true);
    await post({ t: "messages", convId: "c29", items: MSGS, append: true, first: true });
    await sleep(500); // the slide in
    await b.ev(`(() => { window.L = []; for (const t of ["pointercancel", "click"]) document.addEventListener(t, (e) => L.push(t + ":" + e.target.className), true); })()`, true);
    // The centre of a message's bubble that is on screen (the list is scrolled to its end).
    const at = (text) => b.ev(`(() => { const m = [...document.querySelectorAll(".msg")].find((n) => n.textContent.includes(${JSON.stringify(text)}));
      const r = m.querySelector(".bubble").getBoundingClientRect(); return [Math.round(r.left + r.width / 2), Math.round(r.top + r.height / 2)]; })()`, true);
    const touch = (type, x, y) => b.send("Input.dispatchTouchEvent", { type, touchPoints: type === "touchEnd" ? [] : [{ x, y }] }, b.sessionId);
    const state = () => b.ev(`({ sheet: document.querySelectorAll(".action-sheet").length, reply: document.querySelector(".reply-bar .quote-text")?.textContent ?? null,
      scroll: document.querySelector(".messages").scrollTop, focus: document.activeElement?.className ?? null, L: L.splice(0) })`, true);

    // The "…" is visually hidden on touch but still rendered (a tab stop, named for screen readers).
    const dots = await b.ev(`(() => { const d = document.querySelector(".msg-actions"); const r = d.getBoundingClientRect();
      return { display: getComputedStyle(d).display, w: r.width, h: r.height }; })()`, true);
    assert.notEqual(dots.display, "none");
    assert.ok(dots.w <= 1 && dots.h <= 1, `visually hidden: ${JSON.stringify(dots)}`);
    // Long press: open while held, still open after the release.
    let [x, y] = await at("message 57");
    await touch("touchStart", x, y);
    await sleep(700);
    assert.equal((await state()).sheet, 1, "the sheet opens while the finger is down");
    await touch("touchEnd", x, y);
    await sleep(300);
    const released = await state();
    assert.equal(released.sheet, 1, "still open after the release");
    // Chrome sent the release's click to the sheet's backdrop, now under the finger: swallowed.
    assert.ok(released.L.includes("click:action-sheet"), "the release's click hit the backdrop: " + released.L.join());
    assert.equal(released.focus, "react-emoji", "focus on the reaction row's first emoji, not the overlay");
    await touch("touchStart", 190, 40);
    await touch("touchEnd", 190, 40);
    await sleep(300);
    assert.equal((await state()).sheet, 0, "a tap on the backdrop closes it");

    // A real scroll from a message, slow with a sideways drift, held past the long-press time.
    [x, y] = await at("message 53");
    const before = (await state()).scroll;
    await touch("touchStart", x, y);
    for (let i = 1; i <= 20; i++) { await touch("touchMove", x + i * 0.6, y + i * 12); await sleep(30); }
    await sleep(700);
    const held = await state();
    await touch("touchEnd", x + 12, y + 240);
    await sleep(300);
    assert.ok(held.L.some((e) => e.startsWith("pointercancel")), "the browser took the scroll: " + held.L.join());
    assert.notEqual(held.scroll, before, "it scrolled");
    assert.equal(held.sheet, 0, "no sheet");
    assert.equal(held.reply, null, "no reply");

    // A swipe right starts a reply (the list back at its end first).
    await b.ev(`(() => { const m = document.querySelector(".messages"); m.scrollTop = m.scrollHeight; })()`, true);
    await sleep(300);
    [x, y] = await at("message 57");
    await touch("touchStart", 60, y);
    for (let i = 1; i <= 10; i++) { await touch("touchMove", 60 + i * 10, y + 1); await sleep(16); }
    const mid = await b.ev(`getComputedStyle([...document.querySelectorAll(".msg")].find((n) => n.textContent.includes("message 57"))).transform`, true);
    await touch("touchEnd", 160, y + 1);
    await sleep(300);
    assert.equal(mid, "matrix(1, 0, 0, 1, 96, 0)", "the bubble follows the finger, capped");
    assert.equal((await state()).reply, "message 57", "a reply starts");
  } finally {
    await b?.close();
    srv.close();
  }
});

// The styled mirror behind the composer's textarea (text styles Task 5, plan R5): the textarea's
// transparent glyphs and the mirror's styled ones sit at the same x, so the caret and a selection
// stay on the drawn text. An own message "Wjil0Oa mM Wjil0Oa" with bold [0,7), italic [8,10) and
// monospace [11,18) is edited (ArrowUp, fillEdit puts its styles in the composer). At character
// indices 0, 7, 11 and 18, a collapsed Range in the mirror has the x (±1 px) of the caret, measured
// with a hidden clone of the textarea (its computed style) holding the text before the index and
// a marker span. At 1600 x 775 and 380 x 775 (phone, touch).
test("mirror_glyphs_sit_under_the_textarea_caret", { skip, timeout: 120000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srcdoc, css } = await readBuild();
  const html = page(srcdoc, css);
  const srv = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html; charset=utf-8" }); r.end(html); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  let b = null;
  const failures = [];
  const BODY = "Wjil0Oa mM Wjil0Oa";
  const RANGES = [{ start: 0, length: 7, kind: "bold" }, { start: 8, length: 2, kind: "italic" }, { start: 11, length: 7, kind: "monospace" }];
  try {
    b = await browser(chrome, "layout-e2e-");
    for (const { width, touch, mode } of [{ width: 1600, touch: false, mode: "desktop" }, { width: 380, touch: true, mode: "phone" }]) {
      const label = `${width}x775`;
      await b.send("Emulation.setDeviceMetricsOverride", { width, height: 775, deviceScaleFactor: 1, mobile: touch }, b.sessionId);
      await b.send("Emulation.setTouchEmulationEnabled", touch ? { enabled: true, maxTouchPoints: 5 } : { enabled: false }, b.sessionId);
      b.resetChild();
      await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
      for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
      assert.ok(b.hasChild(), `${label}: renderer frame not attached`);
      const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
      await post({ t: "layout", mode, touch });
      await post({ t: "release", version: 0, channel: "release", signer: "ab".repeat(32) });
      await post({ t: "screen", screen: "chats" });
      await post({ t: "conversations", items: CONVS, complete: true });
      for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".conv")`, true); i++) await sleep(50);
      await b.ev(`[...document.querySelectorAll(".conv")].find((n) => n.textContent.includes("Chat 0") && !n.textContent.includes("Chat 0", 1 + n.textContent.indexOf("Chat 0"))).click()`, true);
      await sleep(100);
      await post({ t: "messages", convId: "c0", append: true, first: true, items: [{
        id: "own1", convId: "c0", sender: "me", ts: Date.now() - 1000, body: BODY, outgoing: true, status: "sent", attachments: [],
        ranges: RANGES, canEdit: true, editRanges: RANGES,
      }] });
      for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".composer .compose-mirror")`, true); i++) await sleep(50);
      await sleep(touch ? 500 : 100); // the phone's slide in
      const geom = await b.ev(`(() => {
        const ta = document.querySelector(".composer textarea");
        ta.focus();
        ta.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowUp", bubbles: true, cancelable: true }));
        const mirror = document.querySelector(".composer .compose-mirror");
        const tr = ta.getBoundingClientRect(), mr = mirror.getBoundingClientRect();
        // The caret x of the textarea at index i: a clone in its computed style, the text before i, a marker.
        const clone = document.createElement("div");
        const cs = getComputedStyle(ta);
        for (const p of cs) clone.style.setProperty(p, cs.getPropertyValue(p));
        clone.style.setProperty("position", "fixed");
        clone.style.setProperty("left", tr.left + "px");
        clone.style.setProperty("top", tr.top + "px");
        clone.style.setProperty("visibility", "hidden");
        document.body.appendChild(clone);
        const caretX = (i) => {
          const marker = document.createElement("span");
          marker.textContent = "\\u200b";
          clone.replaceChildren(document.createTextNode(ta.value.slice(0, i)), marker);
          return marker.getBoundingClientRect().left - tr.left;
        };
        // The mirror's x at index i: a collapsed Range at the i-th character of its text.
        const mirrorX = (i) => {
          const w = document.createTreeWalker(mirror, NodeFilter.SHOW_TEXT);
          let n, at = 0, last = null;
          while ((n = w.nextNode())) {
            if (i < at + n.data.length) break;
            at += n.data.length;
            last = n;
          }
          const r = document.createRange();
          if (n) r.setStart(n, i - at); else r.setStart(last, last.data.length);
          r.collapse(true);
          const rect = r.getClientRects()[0] ?? r.getBoundingClientRect();
          return rect.left - mr.left;
        };
        const at = [0, 7, 11, 18].map((i) => ({ i, caret: caretX(i), mirror: mirrorX(i) }));
        clone.remove();
        const spans = [...mirror.querySelectorAll("span")].map((s) => s.className + ":" + s.textContent);
        // The textarea stays on the buttons' row (fix round 1: the wrapper may shrink as the textarea did).
        const sr = document.querySelector(".composer .send").getBoundingClientRect();
        const er = document.querySelector(".composer .emoji-btn").getBoundingClientRect();
        return { value: ta.value, text: mirror.textContent, spans, at, ta: [tr.left, tr.top, tr.width, tr.height], mirror: [mr.left, mr.top, mr.width, mr.height],
          row: sr.bottom === tr.bottom && er.bottom === tr.bottom && er.right <= tr.left && sr.left >= tr.right };
      })()`, true);
      trace(label, JSON.stringify(geom));
      if (geom.value !== BODY) failures.push(`${label}: the edit did not fill the composer: ${JSON.stringify(geom.value)}`);
      if (geom.text !== BODY) failures.push(`${label}: mirror text ${JSON.stringify(geom.text)}`);
      if (geom.spans.length !== 3 || !/^draft-bold(-n)?:Wjil0Oa$/.test(geom.spans[0]) || !/^draft-italic(-n)?:mM$/.test(geom.spans[1]) ||
        !/^draft-mono(-n)?:Wjil0Oa$/.test(geom.spans[2])) failures.push(`${label}: mirror spans ${JSON.stringify(geom.spans)}`);
      if (JSON.stringify(geom.ta) !== JSON.stringify(geom.mirror)) failures.push(`${label}: mirror box ${geom.mirror} != textarea box ${geom.ta}`);
      if (geom.ta[3] !== 44) failures.push(`${label}: composer textarea height ${geom.ta[3]}, not 44`);
      if (!geom.row) failures.push(`${label}: the textarea is not on the emoji and send buttons' row`);
      for (const { i, caret, mirror } of geom.at) {
        if (!(Math.abs(caret - mirror) <= 1)) failures.push(`${label}: index ${i}: caret x ${caret} but mirror x ${mirror}`);
      }
    }
  } finally {
    await b?.close();
    srv.close();
  }
  assert.deepEqual(failures, []);
});

// Fix round 1: a draft of 12 lines (one wraps) scrolled to its end in the textarea. The mirror
// has the textarea's scrollTop, and at the last line's bold run edges the caret (x and y, from a
// clone of the textarea: its computed style, its own scrollbar, the same scrollTop) sits on the
// mirror's text. The textarea keeps its own box (line height `normal`, no scrollbar gutter).
test("mirror_follows_a_scrolled_multi_line_draft", { skip, timeout: 120000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srcdoc, css } = await readBuild();
  const html = page(srcdoc, css);
  const srv = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html; charset=utf-8" }); r.end(html); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  let b = null;
  const failures = [];
  const lines = Array.from({ length: 11 }, (_, i) => "line " + (i + 1));
  lines[5] = "a long line that wraps ".repeat(8).trim();
  const BODY = lines.join("\n") + "\nend bold here";
  const boldAt = BODY.lastIndexOf("bold");
  const RANGES = [{ start: boldAt, length: 4, kind: "bold" }];
  try {
    b = await browser(chrome, "layout-e2e-");
    for (const { width, touch, mode } of [{ width: 1600, touch: false, mode: "desktop" }, { width: 380, touch: true, mode: "phone" }]) {
      const label = `${width}x775`;
      await b.send("Emulation.setDeviceMetricsOverride", { width, height: 775, deviceScaleFactor: 1, mobile: touch }, b.sessionId);
      await b.send("Emulation.setTouchEmulationEnabled", touch ? { enabled: true, maxTouchPoints: 5 } : { enabled: false }, b.sessionId);
      b.resetChild();
      await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
      for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
      assert.ok(b.hasChild(), `${label}: renderer frame not attached`);
      const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
      await post({ t: "layout", mode, touch });
      await post({ t: "release", version: 0, channel: "release", signer: "ab".repeat(32) });
      await post({ t: "screen", screen: "chats" });
      await post({ t: "conversations", items: CONVS, complete: true });
      for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".conv")`, true); i++) await sleep(50);
      await b.ev(`[...document.querySelectorAll(".conv")].find((n) => / Chat 0$|^Chat 0\\b(?!\\d)/.test(n.textContent) || n.textContent.match(/Chat 0(?!\\d)/)).click()`, true);
      await sleep(100);
      await post({ t: "messages", convId: "c0", append: true, first: true, items: [{
        id: "own1", convId: "c0", sender: "me", ts: Date.now() - 1000, body: BODY, outgoing: true, status: "sent", attachments: [],
        ranges: RANGES, canEdit: true, editRanges: RANGES,
      }] });
      for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".composer .compose-mirror")`, true); i++) await sleep(50);
      await sleep(touch ? 500 : 100);
      await b.ev(`(() => {
        const ta = document.querySelector(".composer textarea");
        ta.focus();
        ta.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowUp", bubbles: true, cancelable: true }));
        ta.setSelectionRange(ta.value.length, ta.value.length);
        ta.scrollTop = ta.scrollHeight;
      })()`, true);
      await sleep(300); // the scroll event
      const geom = await b.ev(`(() => {
        const ta = document.querySelector(".composer textarea");
        const mirror = document.querySelector(".composer .compose-mirror");
        const tr = ta.getBoundingClientRect(), mr = mirror.getBoundingClientRect();
        const cs = getComputedStyle(ta);
        const clone = document.createElement("div");
        for (const p of cs) clone.style.setProperty(p, cs.getPropertyValue(p));
        clone.style.setProperty("position", "fixed");
        clone.style.setProperty("left", tr.left + "px");
        clone.style.setProperty("top", tr.top + "px");
        clone.style.setProperty("visibility", "hidden");
        document.body.appendChild(clone);
        const caret = (i) => {
          const marker = document.createElement("span");
          marker.textContent = "\\u200b";
          clone.replaceChildren(document.createTextNode(ta.value.slice(0, i)), marker, document.createTextNode(ta.value.slice(i)));
          clone.scrollTop = ta.scrollTop;
          const r = marker.getBoundingClientRect();
          return [r.left - tr.left, r.top - tr.top];
        };
        const inMirror = (i) => {
          const w = document.createTreeWalker(mirror, NodeFilter.SHOW_TEXT);
          let n, at = 0, last = null;
          while ((n = w.nextNode())) { if (i < at + n.data.length) break; at += n.data.length; last = n; }
          const r = document.createRange();
          if (n) r.setStart(n, i - at); else r.setStart(last, last.data.length);
          r.collapse(true);
          const rect = r.getClientRects()[0] ?? r.getBoundingClientRect();
          return [rect.left - mr.left, rect.top - mr.top];
        };
        const at = [${boldAt}, ${boldAt + 4}, ta.value.length].map((i) => ({ i, caret: caret(i), mirror: inMirror(i) }));
        const cloneBar = clone.offsetWidth - clone.clientWidth;
        clone.remove();
        return { value: ta.value, ts: ta.scrollTop, ms: mirror.scrollTop, scrolled: ta.scrollHeight > ta.clientHeight, at,
          lh: cs.lineHeight, gutter: cs.scrollbarGutter, bar: ta.offsetWidth - ta.clientWidth - 2, cloneBar,
          bold: [...mirror.querySelectorAll("span")].map((s) => s.className + ":" + s.textContent) };
      })()`, true);
      trace(label, JSON.stringify(geom));
      if (geom.value !== BODY) failures.push(`${label}: the edit did not fill the composer`);
      if (!geom.scrolled || geom.ts <= 0) failures.push(`${label}: the draft does not scroll (${geom.ts})`);
      if (geom.ms !== geom.ts) failures.push(`${label}: mirror scrollTop ${geom.ms} != textarea ${geom.ts}`);
      if (geom.lh !== "normal" || geom.gutter !== "auto") failures.push(`${label}: textarea line-height ${geom.lh}, scrollbar-gutter ${geom.gutter}`);
      if (geom.bar !== geom.cloneBar - 2) failures.push(`${label}: clone scrollbar ${geom.cloneBar - 2} != textarea's ${geom.bar}`);
      if (!(geom.bold.length === 1 && /^draft-bold(-n)?:bold$/.test(geom.bold[0]))) failures.push(`${label}: mirror spans ${JSON.stringify(geom.bold)}`);
      for (const { i, caret, mirror } of geom.at) {
        if (!(Math.abs(caret[0] - mirror[0]) <= 1 && Math.abs(caret[1] - mirror[1]) <= 1)) {
          failures.push(`${label}: index ${i}: caret ${caret} but mirror ${mirror}`);
        }
      }
    }
  } finally {
    await b?.close();
    srv.close();
  }
  assert.deepEqual(failures, []);
});

// The formatting toolbar on a selection (text styles Task 6, plan R9), 380 x 775, layout phone +
// touch, touch emulation: a selection in the composer shows div.format-toolbar inside the window,
// above the selection's line (a Range over the mirror's text) without covering it. A tap on Bold
// (Input.dispatchTouchEvent) leaves focus and the selection in the textarea and bolds the word in
// the mirror; collapsing the selection hides the toolbar.
test("touch_selection_shows_the_toolbar_inside_the_window", { skip, timeout: 120000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srcdoc, css } = await readBuild();
  const html = page(srcdoc, css);
  const srv = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html; charset=utf-8" }); r.end(html); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  let b = null;
  try {
    b = await browser(chrome, "layout-e2e-");
    await b.send("Emulation.setDeviceMetricsOverride", { width: 380, height: 775, deviceScaleFactor: 1, mobile: true }, b.sessionId);
    await b.send("Emulation.setTouchEmulationEnabled", { enabled: true, maxTouchPoints: 5 }, b.sessionId);
    b.resetChild();
    await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
    for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
    assert.ok(b.hasChild(), "renderer frame not attached");
    const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
    await post({ t: "layout", mode: "phone", touch: true });
    await post({ t: "release", version: 0, channel: "release", signer: "ab".repeat(32) });
    await post({ t: "screen", screen: "chats" });
    await post({ t: "conversations", items: CONVS, complete: true });
    for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".conv")`, true); i++) await sleep(50);
    await b.ev(`document.querySelector(".conv").click()`, true);
    await post({ t: "messages", convId: "c29", items: MSGS, append: true, first: true });
    for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".composer .compose-mirror")`, true); i++) await sleep(50);
    await sleep(500); // the slide in
    // A tap on the textarea focuses it (as a finger does), then a selection in it.
    const touch = (type, x, y) => b.send("Input.dispatchTouchEvent", { type, touchPoints: type === "touchEnd" ? [] : [{ x, y }] }, b.sessionId);
    const taAt = await b.ev(`(() => { const r = document.querySelector(".composer textarea").getBoundingClientRect();
      return [Math.round(r.left + r.width / 2), Math.round(r.top + r.height / 2)]; })()`, true);
    await touch("touchStart", ...taAt);
    await touch("touchEnd", ...taAt);
    await sleep(200);
    await b.ev(`(() => {
      const ta = document.querySelector(".composer textarea");
      ta.value = "make this word bold";
      ta.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText" }));
      ta.setSelectionRange(10, 14);
    })()`, true);
    await sleep(300); // selectionchange
    const geom = () => b.ev(`(() => {
      const ta = document.querySelector(".composer textarea");
      const mirror = document.querySelector(".composer .compose-mirror");
      const bar = document.querySelector(".composer .format-toolbar");
      const w = document.createTreeWalker(mirror, NodeFilter.SHOW_TEXT);
      let n, at = 0, s = null, e = null;
      while ((n = w.nextNode())) {
        if (!s && ta.selectionStart < at + n.data.length) s = [n, ta.selectionStart - at];
        if (ta.selectionEnd <= at + n.data.length) { e = [n, ta.selectionEnd - at]; break; }
        at += n.data.length;
      }
      const range = document.createRange();
      range.setStart(...s); range.setEnd(...e);
      const line = range.getClientRects()[0];
      const r = bar?.getBoundingClientRect();
      const bold = bar?.querySelector(".format-bold")?.getBoundingClientRect();
      return { bar: r ? [r.left, r.top, r.right, r.bottom] : null, line: [line.left, line.top, line.right, line.bottom],
        bold: bold ? [Math.round(bold.left + bold.width / 2), Math.round(bold.top + bold.height / 2)] : null,
        win: [innerWidth, innerHeight], focus: document.activeElement === ta, sel: [ta.selectionStart, ta.selectionEnd],
        spans: [...mirror.querySelectorAll("span")].map((x) => x.className + ":" + x.textContent),
        pressed: bar ? [...bar.querySelectorAll("[aria-pressed=true]")].map((x) => x.className) : null };
    })()`, true);
    const g = await geom();
    trace(JSON.stringify(g));
    assert.ok(g.bar, "a selection shows the toolbar");
    const [l, t, r, btm] = g.bar;
    assert.ok(l >= 0 && t >= 0 && r <= g.win[0] && btm <= g.win[1], `inside the window: ${g.bar} in ${g.win}`);
    assert.ok(btm <= g.line[1] || t >= g.line[3], `does not cover the selection's line: ${g.bar} vs ${g.line}`);
    assert.ok(btm <= g.line[1], `above the line (room above): ${g.bar} vs ${g.line}`);
    // A tap on Bold: the textarea keeps focus and its selection; the word is bold in the mirror.
    await touch("touchStart", ...g.bold);
    await touch("touchEnd", ...g.bold);
    await sleep(300);
    const h = await geom();
    trace(JSON.stringify(h));
    assert.equal(h.focus, true, "the textarea keeps focus");
    assert.deepEqual(h.sel, [10, 14], "and its selection");
    assert.ok(h.spans.length === 1 && /^draft-bold(-n)?:word$/.test(h.spans[0]), `mirror spans ${JSON.stringify(h.spans)}`);
    assert.deepEqual(h.pressed, ["format-bold"]);
    // Collapsed: gone.
    await b.ev(`document.querySelector(".composer textarea").setSelectionRange(3, 3)`, true);
    await sleep(300);
    assert.equal(await b.ev(`document.querySelectorAll(".format-toolbar").length`, true), 0, "a collapsed selection hides it");
  } finally {
    await b?.close();
    srv.close();
  }
});

// Voice notes (R3): the shell's mic button (shell.css .voice-mic, placed by MIC_SLOT_PX as
// voice-strip.ts placeMic does) covers the renderer's Send button exactly, in every layout: the
// renderer's .send (hidden with .slot while the composer is empty) offset by the frame's rect.
// Desktop's stacked 800 px layout offers no slot (the chat scrolls under the list).
test("the_shell_mic_slot_covers_the_renderers_send_button", { skip, timeout: 240000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srcdoc, css } = await readBuild();
  assert.match(css, /\.voice-mic\s*\{/, "shell.css styles the mic");
  const html = page(srcdoc, css);
  // The page, and the shell's own placement module (ui/build/voice-strip.js and its import).
  const srv = http.createServer((q, r) => {
    const js = { "/voice-strip.js": "voice-strip.js", "/playback.js": "playback.js" }[q.url];
    if (js) { r.writeHead(200, { "content-type": "text/javascript; charset=utf-8" }); r.end(readFileSync(join(BUILD, js))); return; }
    r.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    r.end(html);
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const VS = await import(new URL("file://" + join(BUILD, "voice-strip.js")).href);
  let b = null;
  const failures = [];
  try {
    b = await browser(chrome, "layout-e2e-");
    for (const { width, height, touch, mode } of CASES) {
      const label = `${width}x${height}${touch ? " touch" : ""}`;
      await b.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: touch && width === 380 }, b.sessionId);
      await b.send("Emulation.setTouchEmulationEnabled", touch ? { enabled: true, maxTouchPoints: 5 } : { enabled: false }, b.sessionId);
      b.resetChild();
      await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
      for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
      assert.ok(b.hasChild(), `${label}: renderer frame not attached`);
      const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
      await post({ t: "layout", mode, touch });
      await post({ t: "release", version: 0, channel: "release", signer: "ab".repeat(32) });
      await post({ t: "screen", screen: "chats" });
      await post({ t: "conversations", items: CONVS, complete: true });
      for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".conv")`, true); i++) await sleep(50);
      await b.ev(`document.querySelector(".conv").click()`, true);
      await post({ t: "messages", convId: "c29", items: MSGS.slice(0, 10), append: true, first: true });
      await sleep(500); // the phone's 200 ms slide
      const send = await b.ev(`(() => {
        const s = document.querySelector(".composer .send"), r = s.getBoundingClientRect();
        return { rect: [r.left, r.top, r.width, r.height], slot: s.classList.contains("slot"), vis: getComputedStyle(s).visibility };
      })()`, true);
      // The shell's own code makes and places it (renderMicButton, placeMic).
      const top = await b.ev(`import("/voice-strip.js").then((VS) => {
        const m = VS.renderMicButton(true, document);
        VS.placeMic(m, ${JSON.stringify(mode)});
        document.body.appendChild(m);
        const r = m.getBoundingClientRect(), f = document.querySelector("iframe.renderer").getBoundingClientRect();
        return { mic: [r.left, r.top, r.width, r.height], frame: [f.left, f.top] };
      })`);
      trace(label, JSON.stringify({ send, top }));
      if (width === 800) {
        // Desktop's narrow window wraps the chat under the list and the chats screen scrolls:
        // the Send button is not at a fixed place, so no slot is offered and Send stays as it was.
        if (send.slot || send.vis !== "visible") failures.push(`${label}: a slot is offered in the stacked layout (${JSON.stringify(send)})`);
        // Widened (no reload): side by side again, the slot is offered.
        await b.send("Emulation.setDeviceMetricsOverride", { width: 1600, height, deviceScaleFactor: 1, mobile: false }, b.sessionId);
        await sleep(300);
        const wide = await b.ev(`document.querySelector(".composer .send").classList.contains("slot")`, true);
        if (!wide) failures.push(`${label}: widened to 1600, the slot is not offered again`);
        continue;
      }
      if (!send.slot || send.vis !== "hidden") failures.push(`${label}: the empty composer's Send is not hidden in its slot (${JSON.stringify(send)})`);
      const want = [send.rect[0] + top.frame[0], send.rect[1] + top.frame[1], send.rect[2], send.rect[3]];
      if (want.some((v, i) => Math.abs(v - top.mic[i]) > 1)) {
        failures.push(`${label}: the mic ${JSON.stringify(top.mic)} is not over the renderer's Send ${JSON.stringify(want)}`);
      }
      if (top.mic[2] !== VS.MIC_SIZE_PX || top.mic[3] !== VS.MIC_SIZE_PX) failures.push(`${label}: the mic is ${top.mic[2]}x${top.mic[3]}`);
      // Nothing of the renderer that busy() does not count sits under the mic's box: a toast
      // shown (the pane's status line, in flow above the composer), the reply bar, a note.
      const under = await b.ev(`(() => {
        document.querySelector(".toast").textContent = "The original message can't be shown";
        const s = document.querySelector(".composer .send").getBoundingClientRect();
        const hit = (n) => { const r = n.getBoundingClientRect(); return r.width > 0 && r.left < s.right && r.right > s.left && r.top < s.bottom && r.bottom > s.top; };
        const ok = (n) => n.closest(".send") || n.contains(document.querySelector(".composer .send"));
        const pts = [[s.left + 1, s.top + 1], [s.right - 1, s.top + 1], [s.left + 1, s.bottom - 1], [s.right - 1, s.bottom - 1], [(s.left + s.right) / 2, (s.top + s.bottom) / 2]];
        const at = [...new Set(pts.flatMap(([x, y]) => document.elementsFromPoint(x, y)))].filter((n) => !ok(n)).map((n) => n.className || n.tagName);
        const toast = hit(document.querySelector(".toast"));
        document.querySelector(".toast").textContent = "";
        return { at, toast };
      })()`, true);
      if (under.toast || under.at.length > 0) failures.push(`${label}: under the mic's box: ${JSON.stringify(under)}`);
    }
  } finally {
    await b?.close();
    srv.close();
  }
  assert.deepEqual(failures, []);
});

// Hidden spoilers sparkle (renderer.css): in real Chrome the dot layers (::before drifting,
// ::after drifting and blinking) animate, a revealed spoiler has no dot layer and no cover, and
// with reduced motion (a second Chrome launched with --force-prefers-reduced-motion, which
// reaches the sandboxed frame; Emulation.setEmulatedMedia on the top page does not) the dots
// stand still but are still drawn.
const SPOILER_MSGS = [false, true].map((outgoing, i) => ({
  id: "s" + i, convId: "c29", sender: outgoing ? "me" : "a", ts: 1e12 + i * 1000, outgoing, status: "read", attachments: [],
  body: "The ending: the butler did it", ranges: [{ start: 12, length: 17, kind: "spoiler" }],
}));
const SPOILER_STATE = `(async () => {
  const s = document.querySelector(".msg.out .spoiler");
  const pe = (p) => getComputedStyle(s, p);
  const t0 = [pe("::before").transform, pe("::after").transform];
  await new Promise((r) => setTimeout(r, 400));
  const out = {
    n: document.querySelectorAll(".spoiler").length, reduce: matchMedia("(prefers-reduced-motion: reduce)").matches,
    names: [pe("::before").animationName, pe("::after").animationName],
    moved: t0[0] !== pe("::before").transform || t0[1] !== pe("::after").transform,
    running: document.getAnimations().filter((a) => a.playState === "running" && /^sp-/.test(a.animationName)).length,
    dots: [pe("::before").backgroundImage.split("radial-gradient(").length - 1, pe("::after").backgroundImage.split("radial-gradient(").length - 1],
    content: pe("::before").content, overflow: getComputedStyle(s).overflow,
  };
  s.click();
  await new Promise((r) => setTimeout(r, 100));
  const v = document.querySelector(".msg.out .spoiler.revealed");
  out.revealed = v && { text: v.textContent, before: getComputedStyle(v, "::before").content, after: getComputedStyle(v, "::after").content,
    bg: getComputedStyle(v).backgroundImage, anim: getComputedStyle(v).animationName };
  return out;
})()`;

test("hidden_spoilers_sparkle_reveal_without_dots_and_stand_still_with_reduced_motion", { skip, timeout: 120000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srcdoc, css } = await readBuild();
  const html = page(srcdoc, css);
  const srv = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html; charset=utf-8" }); r.end(html); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  try {
    for (const reduce of [false, true]) {
      // One Chrome at a time: the second starts after the first is closed.
      const b = await browser(chrome, "layout-e2e-", reduce ? ["--force-prefers-reduced-motion"] : []);
      try {
        await b.send("Emulation.setDeviceMetricsOverride", { width: 800, height: 775, deviceScaleFactor: 1, mobile: false }, b.sessionId);
        b.resetChild();
        await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
        for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
        assert.ok(b.hasChild(), "renderer frame not attached");
        const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
        await post({ t: "layout", mode: "desktop", touch: false });
        await post({ t: "release", version: 0, channel: "release", signer: "ab".repeat(32) });
        await post({ t: "screen", screen: "chats" });
        await post({ t: "conversations", items: CONVS, complete: true });
        for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".conv")`, true); i++) await sleep(50);
        await b.ev(`document.querySelector(".conv").click()`, true);
        await post({ t: "messages", convId: "c29", items: SPOILER_MSGS, append: true, first: true });
        for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".msg.out .spoiler")`, true); i++) await sleep(50);
        const st = await b.ev(SPOILER_STATE, true);
        trace("spoiler", reduce, JSON.stringify(st));
        assert.equal(st.n, 2);
        assert.equal(st.reduce, reduce);
        assert.equal(st.content, '""', "a dot layer is drawn");
        assert.equal(st.overflow, "hidden", "clipped to the spoiler");
        assert.ok(st.dots[0] >= 10 && st.dots[1] >= 10, `dots on both layers: ${st.dots}`);
        if (reduce) {
          assert.deepEqual(st.names, ["none", "none"], "reduced motion: no animation");
          assert.equal(st.moved, false, "reduced motion: the dots stand still");
          assert.equal(st.running, 0);
        } else {
          assert.match(st.names[0], /^sp-drift-/);
          assert.match(st.names[1], /sp-drift-.*sp-blink|sp-blink.*sp-drift-/);
          assert.equal(st.moved, true, "the dots drift");
          assert.ok(st.running >= 6, `the dot layers animate: ${st.running}`);
        }
        assert.ok(st.revealed, "the click reveals the spoiler");
        assert.equal(st.revealed.text, "the butler did it");
        assert.deepEqual([st.revealed.before, st.revealed.after, st.revealed.bg, st.revealed.anim], ["none", "none", "none", "none"], "no dots once revealed");
      } finally {
        await b.close();
      }
    }
  } finally {
    srv.close();
  }
});

// Note to Self (facts 6.16) has no kind line: an unread badge alone on its second line still
// sits at the right edge, lined up with the other rows' badges.
test("note_to_self_unread_badge_lines_up_with_the_others", { skip, timeout: 120000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srcdoc, css } = await readBuild();
  const html = page(srcdoc, css);
  const srv = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html; charset=utf-8" }); r.end(html); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  let b = null;
  try {
    b = await browser(chrome, "layout-e2e-");
    for (const { width, mode, touch } of [{ width: 1600, mode: "desktop", touch: false }, { width: 380, mode: "phone", touch: true }]) {
      await b.send("Emulation.setDeviceMetricsOverride", { width, height: 775, deviceScaleFactor: 1, mobile: false }, b.sessionId);
      b.resetChild();
      await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
      for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
      assert.ok(b.hasChild(), "renderer frame not attached");
      const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
      await post({ t: "layout", mode, touch });
      await post({ t: "release", version: 0, channel: "release", signer: "ab".repeat(32) });
      await post({ t: "screen", screen: "chats" });
      await post({ t: "conversations", complete: true, items: [
        { id: "11111111-2222-4333-8444-555555555555", kind: "direct", title: "x", lastTs: 3, unread: 4, autoKeep: false, noteToSelf: true },
        { id: "c1", kind: "direct", title: "Chat 1", lastTs: 2, unread: 2, autoKeep: false },
        { id: "g:" + "ab".repeat(32), kind: "group", title: "Group", lastTs: 1, unread: 120, autoKeep: false, sendState: "ok" },
      ] });
      for (let i = 0; i < 100 && await b.ev(`document.querySelectorAll(".conv .badge").length`, true) < 3; i++) await sleep(50);
      const g = await b.ev(`[...document.querySelectorAll(".conv")].map((r) => {
        const badge = r.querySelector(".badge").getBoundingClientRect(), time = r.querySelector(".time").getBoundingClientRect();
        return { name: r.querySelector(".name").textContent, badge: badge.right, time: time.right };
      })`, true);
      assert.equal(g[0].name, "Note to Self", mode);
      for (const r of g) {
        assert.ok(Math.abs(r.badge - g[1].badge) <= 0.5, `${mode}: ${JSON.stringify(g)}`);
        assert.ok(Math.abs(r.badge - r.time) <= 0.5, `${mode}: badge under the time ${JSON.stringify(r)}`);
      }
    }
  } finally {
    await b?.close();
    srv.close();
  }
});

// Pinned chats (facts 7.8): "Pinned" over Note to Self, a group and an empty placeholder, then
// "Chats" over the rest, in every layout. Desktop's 40 px header (Android's 48 dp in phone) with
// the 16 px gutter, no pin glyph, the badges still under the time, no sideways scroll; the
// headers go with the last pin. PIN_SHOT=<dir> writes <dir>/pinned-<mode>.png before the unpin.
test("pinned_headers_and_order_in_every_layout", { skip, timeout: 180000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srcdoc, css } = await readBuild();
  const html = page(srcdoc, css);
  const srv = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html; charset=utf-8" }); r.end(html); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const nts = { id: "11111111-2222-4333-8444-555555555555", kind: "direct", title: "x", lastTs: 1e12 + 10, unread: 0, autoKeep: false, noteToSelf: true, pinned: 0 };
  const group = { id: "g:" + "ab".repeat(32), kind: "group", title: "Crew", lastTs: 1e12, unread: 3, autoKeep: false, sendState: "ok", pinned: 1 };
  const placeholder = { id: "22222222-2222-4333-8444-555555555555", kind: "direct", title: "Pia", lastTs: 0, unread: 0, autoKeep: false, pinned: 2 };
  const rest = Array.from({ length: 6 }, (_, i) => ({ id: "c" + i, kind: "direct", title: "Chat " + i, lastTs: 1e12 + i, unread: i === 2 ? 12 : 0, autoKeep: false }));
  const expected = ["# Pinned", "Note to Self", "Crew", "Pia", "# Chats", "Chat 5", "Chat 4", "Chat 3", "Chat 2", "Chat 1", "Chat 0"];
  let b = null;
  try {
    b = await browser(chrome, "layout-e2e-");
    for (const { width, mode, touch } of [
      { width: 1600, mode: "desktop", touch: false }, { width: 1024, mode: "tablet", touch: true }, { width: 380, mode: "phone", touch: true },
    ]) {
      await b.send("Emulation.setDeviceMetricsOverride", { width, height: 775, deviceScaleFactor: 1, mobile: touch && width === 380 }, b.sessionId);
      await b.send("Emulation.setTouchEmulationEnabled", touch ? { enabled: true, maxTouchPoints: 5 } : { enabled: false }, b.sessionId);
      b.resetChild();
      await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
      for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
      assert.ok(b.hasChild(), "renderer frame not attached");
      const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
      await post({ t: "layout", mode, touch });
      await post({ t: "release", version: 0, channel: "release", signer: "ab".repeat(32) });
      await post({ t: "screen", screen: "chats" });
      await post({ t: "conversations", complete: true, items: [...rest, placeholder, group, nts] });
      for (let i = 0; i < 100 && await b.ev(`document.querySelectorAll(".conv").length`, true) < 9; i++) await sleep(50);
      await sleep(100);
      const g = await b.ev(`(() => {
        const list = document.querySelector("nav.list"), app = document.querySelector(".app");
        const left = list.getBoundingClientRect().left;
        const items = [...list.children].map((e) => e.tagName === "H2" ? "# " + e.textContent : e.querySelector(".name")?.textContent ?? "?");
        const heads = [...list.querySelectorAll(".list-head")].map((h) => {
          const r = document.createRange();
          r.selectNodeContents(h);
          const t = r.getBoundingClientRect();
          return { height: h.getBoundingClientRect().height, text: t.left - left, clipped: h.scrollWidth > h.clientWidth, weight: getComputedStyle(h).fontWeight };
        });
        const badges = [...list.querySelectorAll(".conv")].filter((r) => r.querySelector(".badge")).map((r) => ({
          name: r.querySelector(".name").textContent, badge: r.querySelector(".badge").getBoundingClientRect().right, time: r.querySelector(".time").getBoundingClientRect().right }));
        const ph = [...list.querySelectorAll(".conv")].find((r) => r.querySelector(".name").textContent === "Pia");
        return { items, heads, badges, pins: document.querySelectorAll('[data-icon="pin"]').length, sw: app.scrollWidth, cw: app.clientWidth,
          phTime: ph?.querySelector(".time").textContent ?? null, phBadge: !!ph?.querySelector(".badge") };
      })()`, true);
      assert.deepEqual(g.items, expected, mode);
      assert.equal(g.heads.length, 2, mode);
      for (const h of g.heads) {
        if (mode === "phone") assert.ok(h.height >= 48, `${mode}: ${JSON.stringify(h)}`);
        else assert.equal(h.height, 40, `${mode}: ${JSON.stringify(h)}`);
        assert.ok(Math.abs(h.text - 16) <= 0.5, `${mode}: the header text sits 16 px in ${JSON.stringify(h)}`);
        assert.equal(h.clipped, false, `${mode}: header not clipped`);
        // Desktop font-body-1-bold 600; Android TitleSmall 500 (INFERRED) in phone.
        assert.equal(h.weight, mode === "phone" ? "500" : "600", `${mode}: header weight`);
      }
      // A header too long for the list ends in an ellipsis inside its gutters (a test-only text
      // set on a clone; the real copy is fixed).
      const long = await b.ev(`(() => {
        const list = document.querySelector("nav.list"), h = list.querySelector(".list-head").cloneNode(true);
        const t = h.querySelector(".list-head-text") ?? h;
        t.textContent = "Pinned ".repeat(40);
        list.appendChild(h);
        const hr = h.getBoundingClientRect(), tr = t.getBoundingClientRect(), cs = getComputedStyle(t);
        const out = { overflowing: t.scrollWidth > t.clientWidth, ellipsis: cs.textOverflow, inner: t !== h,
          right: hr.right - tr.right, headW: hr.width, listW: list.clientWidth };
        h.remove();
        return out;
      })()`, true);
      assert.deepEqual({ inner: long.inner, overflowing: long.overflowing, ellipsis: long.ellipsis }, { inner: true, overflowing: true, ellipsis: "ellipsis" },
        `${mode}: ${JSON.stringify(long)}`);
      assert.ok(long.right >= 15.5 && long.headW <= long.listW, `${mode}: the text stays inside the gutter ${JSON.stringify(long)}`);
      assert.equal(g.pins, 0, `${mode}: no pin glyph`);
      assert.equal(g.phTime, "", `${mode}: the placeholder shows no time`);
      assert.equal(g.phBadge, false, `${mode}: the placeholder has no badge`);
      assert.equal(g.badges.length, 2, `${mode}: ${JSON.stringify(g.badges)}`);
      for (const r of g.badges) {
        assert.ok(Math.abs(r.badge - g.badges[0].badge) <= 0.5, `${mode}: ${JSON.stringify(g.badges)}`);
        assert.ok(Math.abs(r.badge - r.time) <= 0.5, `${mode}: badge under the time ${JSON.stringify(r)}`);
      }
      assert.equal(g.sw, g.cw, `${mode}: no sideways scroll`);
      if (process.env.PIN_SHOT) {
        const shot = await b.send("Page.captureScreenshot", { format: "png" }, b.sessionId);
        writeFileSync(join(process.env.PIN_SHOT, `pinned-${mode}.png`), Buffer.from(shot.data, "base64"));
      }
      const { pinned: _n, ...ntsUnpinned } = nts;
      const { pinned: _g, ...groupUnpinned } = group;
      // Unpinned on the phone: both chats come back without `pinned`; the placeholder is dropped
      // by the worker (hidden: true -> conversationRemoved, Task 2).
      await post({ t: "conversations", items: [ntsUnpinned, groupUnpinned] });
      await post({ t: "conversationRemoved", convId: placeholder.id });
      for (let i = 0; i < 100 && await b.ev(`document.querySelectorAll(".list-head").length`, true) > 0; i++) await sleep(50);
      const after = await b.ev(`({ heads: document.querySelectorAll(".list-head").length, rows: document.querySelectorAll(".conv").length })`, true);
      assert.deepEqual(after, { heads: 0, rows: 8 }, `${mode}: the headers go with the last pin`);
    }
  } finally {
    await b?.close();
    srv.close();
  }
});

// Pin from signal-web (Task 5): the chat header's menu holds Pin chat on desktop ("More Info" ⋯,
// a dialog) and tablet (⋮, a bottom sheet after Keep media). The button sits in the header, inside
// the window; the menu is drawn inside the window and its entries are 44 px targets.
// Screenshots of the open menu go to $PIN_MENU_SHOT/pin-menu-<mode>.png (if set).
test("header_menu_pin_in_desktop_and_tablet", { skip, timeout: 120000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srcdoc, css } = await readBuild();
  const html = page(srcdoc, css);
  const srv = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html; charset=utf-8" }); r.end(html); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  let b = null;
  try {
    b = await browser(chrome, "layout-e2e-");
    for (const { width, height, mode, touch, entries, label, glyph } of [
      { width: 1600, height: 775, mode: "desktop", touch: false, entries: ["Pin chat"], label: "More Info", glyph: "\u22ef" },
      { width: 1024, height: 768, mode: "tablet", touch: true, entries: ["Keep media automatically", "Pin chat"], label: "More options", glyph: "\u22ee" },
    ]) {
      await b.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false }, b.sessionId);
      await b.send("Emulation.setTouchEmulationEnabled", touch ? { enabled: true, maxTouchPoints: 5 } : { enabled: false }, b.sessionId);
      b.resetChild();
      await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
      for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
      assert.ok(b.hasChild(), "renderer frame not attached");
      const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
      await post({ t: "layout", mode, touch });
      await post({ t: "release", version: 0, channel: "release", signer: "ab".repeat(32) });
      await post({ t: "screen", screen: "chats" });
      await post({ t: "conversations", items: CONVS, complete: true });
      for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".conv")`, true); i++) await sleep(50);
      await b.ev(`document.querySelector(".conv").click()`, true);
      await post({ t: "messages", convId: "c29", items: MSGS, append: true, first: true });
      for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".pane-head .overflow")`, true); i++) await sleep(50);
      await sleep(300);
      const head = await b.ev(`(() => {
        const btn = document.querySelector(".pane-head .overflow"), h = document.querySelector(".pane-head");
        const r = btn.getBoundingClientRect(), hr = h.getBoundingClientRect();
        return { label: btn.getAttribute("aria-label"), text: btn.textContent, w: r.width, h: r.height,
          inHead: r.top >= hr.top - 0.5 && r.bottom <= hr.bottom + 0.5 && r.right <= hr.right + 0.5, iw: innerWidth };
      })()`, true);
      assert.equal(head.label, label, mode);
      assert.equal(head.text, glyph, mode);
      assert.ok(head.w >= 44 && head.h >= 44, `${mode}: a 44 px target ${JSON.stringify(head)}`);
      assert.ok(head.inHead && head.iw === width, `${mode}: in the header ${JSON.stringify(head)}`);
      await b.ev(`document.querySelector(".pane-head .overflow").click()`, true);
      await sleep(200);
      const menu = await b.ev(`(() => {
        const o = document.querySelector(".overflow-menu"), box = o?.querySelector(".action-box");
        if (!box) return null;
        const r = box.getBoundingClientRect(), cs = getComputedStyle(o);
        const items = [...box.querySelectorAll("button")].map((i) => ({ text: i.textContent, h: i.getBoundingClientRect().height }));
        return { position: cs.position, bg: cs.backgroundColor, box: [r.left, r.top, r.right, r.bottom], iw: innerWidth, ih: innerHeight,
          items };
      })()`, true);
      assert.ok(menu, `${mode}: the menu opens`);
      assert.equal(menu.position, "fixed", mode);
      assert.notEqual(menu.bg, "rgba(0, 0, 0, 0)", `${mode}: the backdrop is drawn`);
      assert.deepEqual(menu.items.map((i) => i.text), entries, mode);
      assert.ok(menu.items.every((i) => i.h >= 44), `${mode}: 44 px entries ${JSON.stringify(menu.items)}`);
      const [l, t, rr, bb] = menu.box;
      assert.ok(l >= 0 && t >= 0 && rr <= menu.iw + 0.5 && bb <= menu.ih + 0.5, `${mode}: inside the window ${JSON.stringify(menu)}`);
      if (process.env.PIN_MENU_SHOT) {
        const shot = await b.send("Page.captureScreenshot", { format: "png" }, b.sessionId);
        writeFileSync(join(process.env.PIN_MENU_SHOT, `pin-menu-${mode}.png`), Buffer.from(shot.data, "base64"));
      }
    }
  } finally {
    await b?.close();
    srv.close();
  }
});

// Pin from signal-web (Task 6): the chat list's row menu in every layout (Desktop's context menu
// by a right click on desktop and tablet, Android's long-press popup on the phone) and the chat
// header's menu (desktop and tablet). Each menu's box lies inside the window, its entries are
// touch-size targets, and nothing scrolls sideways. A right click at the window's corner is
// clamped inside it. Screenshots go to $PIN_ROW_SHOT/pin-row-<mode>.png and pin-head-<mode>.png.
test("pin_menus_in_every_layout", { skip, timeout: 180000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srcdoc, css } = await readBuild();
  const html = page(srcdoc, css);
  const srv = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html; charset=utf-8" }); r.end(html); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  // c28 pinned: the list has its "Pinned" and "Chats" heads; the menu is opened on an unpinned row.
  const convs = CONVS.map((c) => c.id === "c28" ? { ...c, pinned: 0 } : c);
  const shot = async (b, name) => {
    if (!process.env.PIN_ROW_SHOT) return;
    const png = await b.send("Page.captureScreenshot", { format: "png" }, b.sessionId);
    writeFileSync(join(process.env.PIN_ROW_SHOT, `${name}.png`), Buffer.from(png.data, "base64"));
  };
  /** In the renderer: the open menu's box (selector of its layer), its entries, and the sideways scroll. */
  const MENU = (layer) => `(() => {
    const o = document.querySelector(${JSON.stringify(layer)}), box = o?.querySelector(".action-box");
    const s = document.scrollingElement;
    if (!box) return null;
    const r = box.getBoundingClientRect();
    const items = [...box.querySelectorAll("[role=menuitem]")].map((i) => ({ text: i.textContent, h: i.getBoundingClientRect().height,
      icon: !!i.querySelector("svg"), iconW: i.querySelector("svg")?.getBoundingClientRect().width ?? 0 }));
    return { box: [r.left, r.top, r.right, r.bottom], iw: innerWidth, ih: innerHeight, items, radius: getComputedStyle(box).borderTopLeftRadius,
      sw: s.scrollWidth, sl: s.scrollLeft, appSw: document.querySelector(".app").scrollWidth, appCw: document.querySelector(".app").clientWidth,
      open: document.querySelector(".chats").hasAttribute("data-open") };
  })()`;
  const inside = (m, what) => {
    const [l, t, rr, bb] = m.box;
    assert.ok(l >= 0 && t >= 0 && rr <= m.iw + 0.5 && bb <= m.ih + 0.5, `${what}: inside the window ${JSON.stringify(m)}`);
    assert.ok(m.sw <= m.iw && m.sl === 0 && m.appSw <= m.appCw, `${what}: nothing scrolls sideways ${JSON.stringify(m)}`);
  };
  let b = null;
  try {
    b = await browser(chrome, "layout-e2e-");
    for (const { width, height, mode, touch } of [
      { width: 1600, height: 775, mode: "desktop", touch: false },
      { width: 1024, height: 768, mode: "tablet", touch: true },
      { width: 380, height: 775, mode: "phone", touch: true },
    ]) {
      await b.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false }, b.sessionId);
      await b.send("Emulation.setTouchEmulationEnabled", touch ? { enabled: true, maxTouchPoints: 5 } : { enabled: false }, b.sessionId);
      b.resetChild();
      await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
      for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
      assert.ok(b.hasChild(), "renderer frame not attached");
      const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
      await post({ t: "layout", mode, touch });
      await post({ t: "release", version: 0, channel: "release", signer: "ab".repeat(32) });
      await post({ t: "screen", screen: "chats" });
      await post({ t: "conversations", items: convs, complete: true });
      for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".conv")`, true); i++) await sleep(50);
      if (mode !== "phone") {
        // A chat open, for the header's menu (and the row menu over both panes).
        await b.ev(`[...document.querySelectorAll(".conv")].find((r) => r.textContent.includes("Chat 29")).click()`, true);
        await post({ t: "messages", convId: "c29", items: MSGS, append: true, first: true });
        for (let i = 0; i < 100 && !await b.ev(`!!document.querySelector(".pane-head .overflow")`, true); i++) await sleep(50);
      }
      await sleep(300);
      const rowAt = await b.ev(`(() => { const r = [...document.querySelectorAll(".conv")].find((n) => n.textContent.includes("Chat 26")).getBoundingClientRect();
        return [Math.round(r.left + r.width / 2), Math.round(r.top + r.height / 2), r.left, r.bottom]; })()`, true);
      const [x, y, rowLeft, rowBottom] = rowAt;
      const pinLabel = mode === "phone" ? "Pin" : "Pin chat";
      if (mode === "phone") {
        // A real scroll from a row, past the slop and held past LONG_PRESS_MS: no popup, the list scrolled.
        const tp = (type, px, py) => b.send("Input.dispatchTouchEvent", { type, touchPoints: type === "touchEnd" ? [] : [{ x: px, y: py }] }, b.sessionId);
        const listTop = await b.ev(`document.querySelector(".list").scrollTop`, true);
        await tp("touchStart", x, y);
        for (let i = 1; i <= 15; i++) { await tp("touchMove", x + i * 0.5, y - i * 12); await sleep(30); }
        await sleep(700);
        const during = await b.ev(`({ menu: document.querySelectorAll(".row-menu").length, top: document.querySelector(".list").scrollTop })`, true);
        await tp("touchEnd", x + 7, y - 180);
        await sleep(300);
        const after = await b.ev(`({ menu: document.querySelectorAll(".row-menu").length, open: document.querySelector(".chats").hasAttribute("data-open") })`, true);
        assert.equal(during.menu, 0, "phone: a scroll held past the long-press time opens no popup");
        assert.notEqual(during.top, listTop, "phone: the list scrolled");
        assert.equal(after.menu, 0, "phone: none after the release");
        assert.equal(after.open, false, "phone: the scroll opened no chat");
        await b.ev(`document.querySelector(".list").scrollTop = 0`, true);
        await sleep(200);
        // Android's long press: the popup opens while the finger is down and stays after the release.
        const t = (type) => b.send("Input.dispatchTouchEvent", { type, touchPoints: type === "touchEnd" ? [] : [{ x, y }] }, b.sessionId);
        await t("touchStart");
        await sleep(700);
        await t("touchEnd");
        await sleep(300);
        const m = await b.ev(MENU(".row-menu"), true);
        assert.ok(m, "phone: the popup opens");
        assert.deepEqual(m.items.map((i) => i.text), [pinLabel]);
        assert.ok(m.items[0].icon && m.items[0].iconW === 24, `phone: the 24 px pin icon ${JSON.stringify(m.items)}`);
        assert.ok(m.items[0].h >= 48, `phone: a 48 px target ${JSON.stringify(m.items)}`);
        assert.equal(m.radius, "18px");
        assert.ok(await b.ev(`[...document.querySelectorAll(".conv")].find((n) => n.textContent.includes("Chat 26")).hasAttribute("data-menu-open")`, true),
          "phone: the row is drawn selected");
        assert.equal(m.open, false, "phone: the release did not open the chat");
        // SignalContextMenu: 12 px in from the row's start, 12 px under it.
        assert.ok(Math.abs(m.box[0] - (rowLeft + 12)) <= 0.5 && Math.abs(m.box[1] - (rowBottom + 12)) <= 0.5, `phone: anchored to the row ${JSON.stringify({ m, rowLeft, rowBottom })}`);
        inside(m, mode);
        await shot(b, `pin-row-${mode}`);
        continue;
      }
      const right = async (px, py) => {
        for (const type of ["mousePressed", "mouseReleased"]) {
          await b.send("Input.dispatchMouseEvent", { type, x: px, y: py, button: "right", buttons: type === "mousePressed" ? 2 : 0, clickCount: 1 }, b.sessionId);
        }
        await sleep(200);
      };
      await right(x, y);
      let m = await b.ev(MENU(".row-menu"), true);
      assert.ok(m, `${mode}: the row menu opens`);
      assert.deepEqual(m.items.map((i) => i.text), [pinLabel], mode);
      assert.ok(m.items.every((i) => i.h >= 44), `${mode}: 44 px entries ${JSON.stringify(m.items)}`);
      assert.ok(m.items[0].icon && m.items[0].iconW === 16, `${mode}: Desktop's 16 px pin symbol ${JSON.stringify(m.items)}`);
      assert.ok(Math.abs(m.box[0] - x) <= 0.5 && Math.abs(m.box[1] - y) <= 0.5, `${mode}: at the pointer ${JSON.stringify({ m, x, y })}`);
      inside(m, mode);
      await shot(b, `pin-row-${mode}`);
      // Escape closes it; a right click at the window's corner opens it clamped inside.
      await b.ev(`document.querySelector(".row-menu [role=menuitem]").dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }))`, true);
      assert.equal(await b.ev(`document.querySelectorAll(".row-menu").length`, true), 0, `${mode}: Escape closes it`);
      const last = await b.ev(`(() => { const r = [...document.querySelectorAll(".conv")].at(-1); r.scrollIntoView(); const b = r.getBoundingClientRect();
        return [Math.round(b.left + 20), Math.round(b.bottom - 4)]; })()`, true);
      await sleep(100);
      await right(last[0], Math.min(last[1], height - 2));
      m = await b.ev(MENU(".row-menu"), true);
      assert.ok(m, `${mode}: the row menu opens at the bottom`);
      inside(m, `${mode} bottom`);
      await b.ev(`document.querySelector(".row-menu [role=menuitem]").dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }))`, true);
      // The header's menu.
      await b.ev(`document.querySelector(".pane-head .overflow").click()`, true);
      await sleep(200);
      m = await b.ev(MENU(".overflow-menu"), true);
      assert.ok(m, `${mode}: the header menu opens`);
      assert.ok(m.items.some((i) => i.text === "Pin chat" && i.icon && i.iconW === 16), `${mode}: Pin chat with its symbol ${JSON.stringify(m.items)}`);
      assert.ok(m.items.every((i) => i.h >= 44), `${mode}: 44 px entries ${JSON.stringify(m.items)}`);
      inside(m, `${mode} header`);
      await shot(b, `pin-head-${mode}`);
    }
  } finally {
    await b?.close();
    srv.close();
  }
});

// Typing indicators (facts 11.4): Desktop's bubble and row animation, Android's dots on the phone.
test("typing_bubble_and_row_in_every_layout", { skip, timeout: 240000 }, async () => {
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found: set CHROME_BIN or put google-chrome / chromium on PATH");
  const { srcdoc, css } = await readBuild();
  const html = page(srcdoc, css);
  const srv = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html; charset=utf-8" }); r.end(html); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const s = Array.from({ length: 5 }, (_, i) => `0a1b2c3d-4e5f-4a6b-8c7d-00000000000${i + 1}`);
  const ana = { id: "aci:ana", kind: "direct", title: "Ana", lastTs: 1e12 + 2, unread: 0, autoKeep: false };
  const crew = { id: "g:" + "cd".repeat(32), kind: "group", title: "Crew", lastTs: 1e12 + 1, unread: 2, autoKeep: false, sendState: "ok" };
  const rest = Array.from({ length: 4 }, (_, i) => ({ id: "c" + i, kind: "direct", title: "Chat " + i, lastTs: 1e12 - i, unread: 0, autoKeep: false }));
  const crewMsgs = [
    { id: "s1.1", convId: crew.id, sender: s[0], ts: 1e12, body: "Hi all", outgoing: false, status: "received", attachments: [], senderName: "Sam" },
    { id: "s2.1", convId: crew.id, sender: s[1], ts: 1e12 + 1, body: "Hey Sam", outgoing: false, status: "received", attachments: [], senderName: "Tia" },
  ];
  const anaMsgs = [{ id: "a.1", convId: ana.id, sender: "aci:ana", ts: 1e12, body: "Are you there?", outgoing: false, status: "received", attachments: [] }];
  let b = null;
  try {
    b = await browser(chrome, "layout-e2e-");
    for (const { width, mode, touch } of [
      { width: 1600, mode: "desktop", touch: false }, { width: 1024, mode: "tablet", touch: true }, { width: 380, mode: "phone", touch: true },
    ]) {
      await b.send("Emulation.setDeviceMetricsOverride", { width, height: 775, deviceScaleFactor: 1, mobile: touch && width === 380 }, b.sessionId);
      await b.send("Emulation.setTouchEmulationEnabled", touch ? { enabled: true, maxTouchPoints: 5 } : { enabled: false }, b.sessionId);
      b.resetChild();
      await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
      for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
      assert.ok(b.hasChild(), "renderer frame not attached");
      const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
      const inR = (expr) => b.ev(expr, true);
      const until = async (expr, label) => {
        for (let i = 0; i < 100; i++) {
          if (await inR(expr)) return;
          await sleep(50);
        }
        assert.fail(`${mode}: ${label}`);
      };
      const open = async (title) => {
        await inR(`[...document.querySelectorAll(".conv")].find((r) => r.querySelector(".name").textContent === ${JSON.stringify(title)}).click()`);
        await sleep(300); // the phone's slide
      };
      const typingAll = (on) => [
        { t: "typing", convId: ana.id, sender: s[0], on }, ...s.map((x) => ({ t: "typing", convId: crew.id, sender: x, on })),
      ];
      const rows = `Object.fromEntries([...document.querySelectorAll(".conv")].map((r) => [r.querySelector(".name").textContent,
        { h: r.getBoundingClientRect().height, anim: !!r.querySelector(".typing-anim.bare"), kind: !!r.querySelector(".kind") }]))`;
      await post({ t: "layout", mode, touch });
      await post({ t: "release", version: 0, channel: "release", signer: "ab".repeat(32) });
      await post({ t: "screen", screen: "chats" });
      await post({ t: "conversations", complete: true, items: [ana, crew, ...rest] });
      await until(`document.querySelectorAll(".conv").length === 6`, "rows drawn");
      const before = await inR(rows);
      for (const u of typingAll(true)) await post(u);
      await until(`document.querySelectorAll(".conv .typing-anim.bare").length === 2`, "row animations");
      const during = await inR(rows);
      for (const t of ["Ana", "Crew"]) {
        assert.deepEqual({ anim: during[t].anim, kind: during[t].kind }, { anim: true, kind: false }, `${mode}: ${t}'s row`);
        assert.ok(Math.abs(during[t].h - before[t].h) <= 0.5, `${mode}: ${t}'s row keeps its height ${before[t].h} -> ${during[t].h}`);
      }
      assert.deepEqual({ anim: during["Chat 0"].anim, kind: during["Chat 0"].kind }, { anim: false, kind: true }, `${mode}: others keep their line`);
      // Crew open: the bubble is the messages section's last child, with 3 avatars and "+2".
      await open("Crew");
      await post({ t: "messages", convId: crew.id, append: true, first: true, items: crewMsgs });
      await until(`!!document.querySelector(".messages > .msg.in.typing")`, "the bubble");
      await sleep(100);
      const g = await inR(`(() => {
        const sec = document.querySelector(".messages"), bub = sec.lastElementChild, app = document.querySelector(".app");
        const r = bub.getBoundingClientRect(), dot = bub.querySelector(".dot"), rowDot = document.querySelector(".conv .typing-anim.bare .dot");
        const rowAnim = document.querySelector(".conv .typing-anim.bare");
        // Pitch from layout boxes (offsetLeft ignores the dots' scale animation).
        const pitch = (a) => { const d = [...a.querySelectorAll(".dot")]; return [d[1].offsetLeft - d[0].offsetLeft, d[2].offsetLeft - d[1].offsetLeft]; };
        // What is drawn: the phone shows Android's count and two avatars, desktop and tablet Desktop's.
        const shown = (e) => getComputedStyle(e).display !== "none";
        const items = [...bub.querySelectorAll(".typing-avs > .av")].filter(shown);
        // Left to right on screen: the avatars and "+N" by their left edge.
        const order = [...items].sort((x, y) => x.getBoundingClientRect().left - y.getBoundingClientRect().left)
          .map((e) => e.classList.contains("typing-more") ? "+" : e.textContent || "?");
        const bubBox = bub.querySelector(".bubble").getBoundingClientRect();
        const mores = items.filter((e) => e.classList.contains("typing-more"));
        const more = mores[0], newest = bub.querySelector(".typing-avs").lastElementChild;
        // The drawn avatar just left of "+N" (its next drawn DOM sibling in the row-reverse box).
        const left = items[items.indexOf(more) + 1];
        const moreCover = left.getBoundingClientRect().right - more.getBoundingClientRect().left;
        const mr = more.getBoundingClientRect();
        const onTop = document.elementFromPoint(mr.left + mr.width / 2, mr.top + mr.height / 2) === more;
        // Final review M1: the two leftmost avatars, at the middle of their overlap: which is drawn.
        const avs = [...items].filter((e) => !e.classList.contains("typing-more"))
          .sort((x, y) => x.getBoundingClientRect().left - y.getBoundingClientRect().left);
        const [al, ar] = [avs[0].getBoundingClientRect(), avs[1].getBoundingClientRect()];
        const hit = document.elementFromPoint((ar.left + al.right) / 2, al.top + al.height / 2);
        const overlapTop = hit === avs[1] ? "right" : hit === avs[0] ? "left" : String(hit?.className);
        return { last: bub.matches(".msg.in.typing"), avs: items.filter((e) => !e.classList.contains("typing-more")).length, mores: mores.length,
          more: more.textContent, label: more.getAttribute("aria-label"), onTop, overlapTop, overlap: al.right - ar.left,
          inside: r.left >= 0 && r.top >= 0 && r.right <= innerWidth && r.bottom <= innerHeight && r.width > 0,
          sw: app.scrollWidth, cw: app.clientWidth, ssw: sec.scrollWidth, scw: sec.clientWidth,
          dot: getComputedStyle(dot).width, rowDot: rowDot ? getComputedStyle(rowDot).width : null,
          bubbleH: bub.querySelector(".bubble").getBoundingClientRect().height, title: bub.querySelector(".typing-anim").title,
          rowW: rowAnim ? rowAnim.getBoundingClientRect().width : null, rowPitch: rowAnim ? pitch(rowAnim) : null, bubPitch: pitch(bub.querySelector(".typing-anim")),
          order, moreNextToBubble: more.getBoundingClientRect().right > newest.getBoundingClientRect().right, gap: bubBox.left - more.getBoundingClientRect().right,
          dotColor: getComputedStyle(dot).backgroundColor, rowDotColor: rowDot ? getComputedStyle(rowDot).backgroundColor : null,
          moreBg: getComputedStyle(more).backgroundColor, moreColor: getComputedStyle(more).color, ring: getComputedStyle(newest).outlineWidth, ringStyle: getComputedStyle(newest).outlineStyle, moreCover,
          dbg: [...bub.querySelector(".typing-avs").children].map((e) => [e.className, Math.round(e.getBoundingClientRect().left), Math.round(e.getBoundingClientRect().width)]).concat([["bubble", Math.round(bubBox.left), 0]]) };
      })()`);
      // Five typers: Desktop's 3 avatars and "+2"; on the phone Android's 2 avatars and "+3" in slot 3
      // (ConversationTypingView.java L105-108).
      assert.deepEqual({ last: g.last, avs: g.avs, mores: g.mores, more: g.more, label: g.label, inside: g.inside },
        mode === "phone"
          ? { last: true, avs: 2, mores: 1, more: "+3", label: "3 others are typing.", inside: true }
          : { last: true, avs: 3, mores: 1, more: "+2", label: "2 others are typing.", inside: true }, `${mode}: ${JSON.stringify(g)}`);
      assert.equal(g.sw, g.cw, `${mode}: no sideways scroll`);
      assert.equal(g.ssw, g.scw, `${mode}: no sideways scroll in the messages`);
      assert.equal(g.dot, mode === "phone" ? "10px" : "6px", `${mode}: dot size`);
      // Desktop: the newest avatar leftmost, "+N" next to the bubble (TypingBubble L206-238).
      assert.equal(g.order.at(-1), "+", `${mode}: "+N" next to the bubble ${JSON.stringify(g.order)}`);
      assert.ok(g.moreNextToBubble, `${mode}: "+N" right of the avatars`);
      if (mode === "phone") {
        // Android: no ring; the count 12 px over the avatar before it, drawn on top.
        assert.deepEqual([g.ring, g.ringStyle], ["0px", "none"], `${mode}: no avatar ring`);
        assert.ok(Math.abs(g.moreCover - 12) <= 0.5, `${mode}: Android's 12 px overlap (${g.moreCover})`);
        assert.ok(g.onTop, `${mode}: "+N" drawn on top`);
        // Android lays the avatars out left to right, each later one drawn over the one before it
        // (conversation_typing_view.xml L15-109): the right-hand avatar is on top.
        assert.ok(g.overlap > 0, `${mode}: the avatars overlap (${g.overlap})`);
        assert.equal(g.overlapTop, "right", `${mode}: the right-hand avatar drawn on top`);
      } else {
        // Desktop: the newest avatar leftmost and painted on top (TypingBubble L206-238).
        assert.equal(g.overlapTop, "left", `${mode}: the leftmost (newest) avatar drawn on top`);
        assert.equal(g.ring, "3px", `${mode}: the 3 px avatar ring`);
        assert.ok(g.moreCover <= 4.5, `${mode}: "+N" readable (covered ${g.moreCover} px)`);
      }
      // Dark theme dots: Desktop's white; on the phone Android's tints (final review M8): the bubble's
      // conversation_typing_indicator_foreground_tint_normal = signal_colorOnSurfaceVariant #BEBFC5
      // (ConversationTypingView.java L78; values-night/dark_colors.xml L103; core/ui
      // material3_colors_dark.xml L18), the row's signal_icon_tint_secondary = core_grey_25 #b9b9b9
      // (conversation_list_item_view.xml L117; dark_colors.xml L31; core_colors.xml L26).
      assert.deepEqual({ dot: g.dotColor, row: g.rowDotColor, bg: g.moreBg, fg: g.moreColor },
        mode === "phone"
          ? { dot: "rgb(190, 191, 197)", row: "rgb(185, 185, 185)", bg: "rgb(59, 59, 59)", fg: "rgb(185, 185, 185)" }
          : { dot: "rgb(255, 255, 255)", row: "rgb(255, 255, 255)", bg: "rgb(59, 59, 59)", fg: "rgb(185, 185, 185)" },
        `${mode}: dark theme colours`);
      if (mode !== "phone") {
        assert.equal(g.rowDot, "6px", `${mode}: the row's dots`);
        assert.equal(g.bubbleH, 32, `${mode}: Desktop's 32 px bubble`);
        assert.ok(Math.abs(g.rowW - 38) <= 0.5, `${mode}: the row animation is 38 px wide (${g.rowW})`);
        // 38 px with 1 px padding: (36 - 3 × 6) / 2 + 6 = 15 px from dot to dot, in the row and in the 30 px bubble (11 px).
        assert.deepEqual(g.rowPitch, [15, 15], `${mode}: row dot pitch`);
        assert.deepEqual(g.bubPitch, [11, 11], `${mode}: bubble dot pitch`);
        // Desktop's CSS: the box's 8 px margin, and its `flex: 0 1 24px` spacer, which an empty item
        // gets none of in Chromium's max-content width of the box (as in Desktop's own Chromium).
        assert.ok(Math.abs(g.gap - 8) <= 0.5, `${mode}: "+N" to bubble ${g.gap} ${JSON.stringify(g.dbg)}`);
      } else {
        // Android: 10 px dots with 2 px margins, 14 px from dot to dot.
        assert.deepEqual(g.bubPitch, [14, 14], `${mode}: Android's dot pitch`);
      }
      assert.equal(g.title, "Typing animation for this chat");
      if (process.env.TYPING_SHOT) {
        const shot = await b.send("Page.captureScreenshot", { format: "png" }, b.sessionId);
        writeFileSync(join(process.env.TYPING_SHOT, `typing-${mode}.png`), Buffer.from(shot.data, "base64"));
      }
      // The light theme: a gray-05 / gray-60 "+N" (Desktop's).
      await post({ t: "theme", mode: "light" });
      await sleep(50);
      const light = await inR(`(() => { const b = document.querySelector(".messages > .msg.in.typing"), more = [...b.querySelectorAll(".typing-more")].find((e) => getComputedStyle(e).display !== "none");
        const row = document.querySelector(".conv .typing-anim.bare .dot");
        return { dot: getComputedStyle(b.querySelector(".dot")).backgroundColor, row: getComputedStyle(row).backgroundColor,
          bg: getComputedStyle(more).backgroundColor, fg: getComputedStyle(more).color }; })()`);
      // Light: Desktop's gray-60; on the phone Android's signal_colorOnSurfaceVariant #545863 for
      // both (light_colors.xml L29, L102; material3_colors_light.xml L18).
      assert.deepEqual(light, mode === "phone"
        ? { dot: "rgb(84, 88, 99)", row: "rgb(84, 88, 99)", bg: "rgb(233, 233, 233)", fg: "rgb(94, 94, 94)" }
        : { dot: "rgb(94, 94, 94)", row: "rgb(94, 94, 94)", bg: "rgb(233, 233, 233)", fg: "rgb(94, 94, 94)" }, `${mode}: light theme`);
      await post({ t: "theme", mode: "dark" });
      if (mode === "phone") {
        // The row's dots (the list is covered on the phone: measured all the same).
        const rp = await inR(`(() => { const d = [...document.querySelector(".conv .typing-anim.bare").querySelectorAll(".dot")];
          return [d[1].offsetLeft - d[0].offsetLeft, d[2].offsetLeft - d[1].offsetLeft]; })()`);
        assert.deepEqual(rp, [14, 14], "phone: Android's row dot pitch");
      }
      // All off: the bubble and the row animations go.
      for (const u of typingAll(false)) await post(u);
      await until(`!document.querySelector(".typing-anim")`, "all typing gone");
      assert.equal(await inR(`document.querySelectorAll(".conv .kind").length`), 6, `${mode}: every row has its line again`);
      // bubble_shows_again_on_return: Ana open, then the list (back, or another chat), then Ana again.
      await post({ t: "typing", convId: ana.id, sender: s[0], on: true });
      await open("Ana");
      await post({ t: "messages", convId: ana.id, append: true, first: true, items: anaMsgs });
      await until(`!!document.querySelector(".messages > .msg.in.typing")`, "Ana's bubble");
      assert.equal(await inR(`document.querySelectorAll(".messages > .msg.in.typing .av").length`), 0, `${mode}: no avatars in a direct chat`);
      if (mode === "phone") {
        await inR(`document.querySelector(".nav-back").click()`);
        await sleep(300);
      } else await open("Crew");
      await until(`!!document.querySelector(".conv .typing-anim.bare")`, "Ana's row keeps it");
      await open("Ana");
      await post({ t: "messages", convId: ana.id, append: true, first: true, items: anaMsgs });
      await until(`document.querySelector(".messages")?.lastElementChild?.matches(".msg.in.typing") === true`, "bubble_shows_again_on_return");
      // lock_clears_typing_in_the_renderer: the pair screen, then chats again: no animation anywhere.
      await post({ t: "screen", screen: "pair" });
      await post({ t: "screen", screen: "chats" });
      await post({ t: "conversations", complete: true, items: [ana, crew, ...rest] });
      await until(`document.querySelectorAll(".conv").length === 6`, "rows after the lock");
      await open("Ana");
      await post({ t: "messages", convId: ana.id, append: true, first: true, items: anaMsgs });
      await sleep(100);
      assert.equal(await inR(`document.querySelectorAll(".typing-anim").length`), 0, `${mode}: lock_clears_typing_in_the_renderer`);
    }
  } finally {
    await b?.close();
    srv.close();
  }
});
