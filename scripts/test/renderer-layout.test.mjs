// SPDX-License-Identifier: AGPL-3.0-only
// The built renderer in real headless Chrome: mounted like the shell does (sandboxed srcdoc
// iframe.renderer, port handed over), on the chats screen with a chat of 60 messages (every
// third with a reaction chip, whose accessible name is a visually hidden .vh) open. Neither the
// renderer document nor the shell page may be taller than the window, for a CI build (with the
// build banner) and a release, wide and narrow ("I can scroll below the UI").
// Needs ui/build (scripts/bundle.sh builds it, or `npm run --prefix ui build`) and Chrome
// (CHROME_BIN, else google-chrome / chromium on PATH), so it only runs with BUNDLE_E2E=1
// (CI: wasm job, the runner image's Chrome). LAYOUT_TRACE=1 logs its progress.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ROOT = new URL("../../", import.meta.url).pathname;
const BUILD = join(ROOT, "ui", "build");
const skip = process.env.BUNDLE_E2E === "1" ? false : "set BUNDLE_E2E=1 (needs ui/build and Chrome)";

function findChrome() {
  if (process.env.CHROME_BIN) return process.env.CHROME_BIN;
  for (const c of ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"]) {
    const r = spawnSync("sh", ["-c", `command -v ${c}`], { encoding: "utf8" });
    if (r.status === 0 && r.stdout.trim()) return r.stdout.trim();
  }
  return null;
}

const trace = (...a) => { if (process.env.LAYOUT_TRACE) console.error("[layout]", ...a); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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
  return `<!doctype html><html><head><meta charset="utf-8"><style>${css}</style></head><body><script>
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

/** Headless Chrome over CDP; the sandboxed (out-of-process) renderer frame is auto-attached. */
async function browser(chrome) {
  const prof = mkdtempSync(join(tmpdir(), "layout-e2e-"));
  // --no-sandbox: CI runners (and root) may not allow Chrome's user-namespace sandbox; the
  // browser only ever loads this repo's own build from 127.0.0.1. No network beyond that: no
  // component updater, sync, first-run or reporting traffic from the fresh profile.
  const args = ["--headless=new", "--no-sandbox", "--disable-background-networking", "--disable-component-update",
    "--no-first-run", "--no-default-browser-check", "--disable-sync", "--disable-domain-reliability",
    "--metrics-recording-only", "--remote-debugging-port=0", "--user-data-dir=" + prof, "about:blank"];
  const proc = spawn(chrome, args, { stdio: ["ignore", "ignore", "pipe"] });
  const kill = () => {
    proc.kill("SIGKILL");
    proc.stderr.destroy();
    try { rmSync(prof, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch { /* a temp dir */ }
  };
  try {
    return await connect(proc, prof);
  } catch (e) {
    kill();
    throw e;
  }
}

async function connect(proc, prof) {
  const ws = await new Promise((res, rej) => {
    let s = "";
    const t = setTimeout(() => rej(new Error("Chrome did not start: " + s.slice(-500))), 30000);
    proc.once("error", (e) => { clearTimeout(t); rej(e); });
    proc.once("exit", (c) => { clearTimeout(t); rej(new Error(`Chrome exited (${c}): ` + s.slice(-500))); });
    proc.stderr.on("data", (d) => { s += d; const m = s.match(/ws:\/\/\S+/); if (m) { clearTimeout(t); res(m[0]); } });
  });
  const sock = new WebSocket(ws);
  await new Promise((r, j) => { sock.onopen = r; sock.onerror = j; });
  let id = 0;
  let child = null;
  const pend = new Map();
  const send = (method, params = {}, sessionId) => new Promise((res, rej) => {
    const i = ++id;
    pend.set(i, (d) => (d.error ? rej(new Error(`${method}: ${d.error.message}`)) : res(d.result)));
    sock.send(JSON.stringify({ id: i, method, params, sessionId }));
  });
  sock.onmessage = (m) => {
    const d = JSON.parse(m.data);
    if (d.method === "Target.attachedToTarget") {
      child = d.params.sessionId;
      void send("Runtime.runIfWaitingForDebugger", {}, child).catch(() => {});
    }
    if (d.id && pend.has(d.id)) { pend.get(d.id)(d); pend.delete(d.id); }
  };
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Page.enable", {}, sessionId);
  await send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }, sessionId);
  const ev = async (expression, inRenderer = false) => {
    const r = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, inRenderer ? child : sessionId);
    if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails).slice(0, 500));
    return r.result.value;
  };
  return {
    send, ev, sessionId, resetChild: () => { child = null; }, hasChild: () => child !== null,
    // Chrome's helper processes can hold the stderr pipe (and so this test's process) open and
    // write to the profile after the main process got a signal: close it, wait, then clean up.
    close: async () => {
      const exited = new Promise((r) => { if (proc.exitCode !== null) r(); else proc.once("exit", r); });
      await Promise.race([send("Browser.close").catch(() => {}), sleep(2000)]);
      if (!await Promise.race([exited.then(() => true), sleep(5000).then(() => false)])) {
        proc.kill("SIGKILL");
        await exited;
      }
      proc.stderr.destroy();
      sock.close();
      try { rmSync(prof, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch { /* a temp dir */ }
    },
  };
}

const CONVS = Array.from({ length: 30 }, (_, i) => ({ id: "c" + i, kind: "direct", title: "Chat " + i, lastTs: i, unread: 0, autoKeep: false }));
const MSGS = Array.from({ length: 60 }, (_, i) => ({
  id: "m" + i, convId: "c29", sender: "a", ts: 1e12 + i * 1000, body: "message " + i, outgoing: i % 2 === 0,
  status: "read", attachments: [],
  ...(i % 3 === 0 ? { reactions: { chips: [{ emoji: "👍", count: 2, mine: true }], by: [{ name: "You", emoji: "👍", group: 0 }, { name: "B", emoji: "👍", group: 0 }], tabs: [0] } } : {}),
}));
const SIZE = `(() => { const s = document.scrollingElement; scrollTo(0, 1e6); return { sh: s.scrollHeight, ih: innerHeight, st: s.scrollTop }; })()`;

test("renderer_and_shell_are_never_taller_than_the_window", { skip, timeout: 240000 }, async () => {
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
    b = await browser(chrome);
    trace("browser up");
    for (const channel of ["ci-ephemeral", "release"]) {
      for (const width of [1600, 800, 380]) {
        const label = `${channel} ${width}x775`;
        await b.send("Emulation.setDeviceMetricsOverride", { width, height: 775, deviceScaleFactor: 1, mobile: false }, b.sessionId);
        b.resetChild();
        await b.send("Page.navigate", { url: `http://127.0.0.1:${srv.address().port}/` }, b.sessionId);
        for (let i = 0; i < 200 && !(b.hasChild() && await b.ev("window.ready === 1").catch(() => false)); i++) await sleep(50);
        assert.ok(b.hasChild(), `${label}: renderer frame not attached (out-of-process sandboxed iframe expected)`);
        trace(label, "loaded");
        const post = (u) => b.ev(`P.postMessage(${JSON.stringify(u)})`);
        await post({ t: "release", version: 0, channel, signer: "ab".repeat(32) });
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
        const renderer = await b.ev(SIZE, true);
        const shell = await b.ev(SIZE);
        if (renderer.sh !== renderer.ih) failures.push(`${label}: renderer scrollHeight ${renderer.sh} != innerHeight ${renderer.ih}`);
        if (shell.sh !== shell.ih) failures.push(`${label}: shell scrollHeight ${shell.sh} != innerHeight ${shell.ih}`);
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
    b = await browser(chrome);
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
    b = await browser(chrome);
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
