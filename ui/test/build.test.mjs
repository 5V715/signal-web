// SPDX-License-Identifier: AGPL-3.0-only
// Checks on the build output as shipped: entry page, import graph, and the
// renderer srcdoc document actually running (linkedom) behind its port.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { parseHTML } from "linkedom";
import { RENDERER_SRCDOC } from "../build/renderer-bundle.js";
import { XSS_PAYLOADS } from "./xss-corpus.mjs";

const BUILD = join(dirname(fileURLToPath(import.meta.url)), "..", "build");
const tick = () => new Promise((r) => setTimeout(r, 5));

test("index_app_has_no_inline_script", () => {
  const html = readFileSync(join(BUILD, "index-app.html"), "utf8");
  const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)];
  assert.equal(scripts.length, 1);
  assert.match(scripts[0][1], /type="module"/);
  assert.match(scripts[0][1], /src="\.\/shell\.js"/);
  assert.equal(scripts[0][2].trim(), "");
  assert.ok(!/\son[a-z]+=/i.test(html), "no inline handlers");
  assert.ok(!/https?:\/\//.test(html), "no external resources");
});

test("import_graph_is_local_and_complete", () => {
  const files = [];
  const walk = (d) => { for (const f of readdirSync(d)) { const p = join(d, f); if (statSync(p).isDirectory()) walk(p); else if (/\.m?js$/.test(f)) files.push(p); } };
  walk(BUILD);
  // vendor/ is web/'s audited copy of noble-ed25519 (its header comment shows npm usage).
  files.splice(0, files.length, ...files.filter((f) => !f.includes("/vendor/")));
  const missing = [];
  for (const f of files) {
    const src = readFileSync(f, "utf8");
    for (const m of src.matchAll(/^\s*(?:import|export)\b[^"'\n]*?from\s*["']([^"']+)["']|^\s*import\s*["']([^"']+)["']/gm)) {
      const spec = m[1] ?? m[2];
      assert.ok(spec.startsWith("./") || spec.startsWith("../"), `${f}: non-relative import ${spec}`);
      const target = resolve(dirname(f), spec);
      if (!existsSync(target)) missing.push(target.slice(BUILD.length + 1));
    }
    assert.ok(!/https?:\/\/[^\s"'`]*\.(js|mjs|css|woff2?)\b/.test(src), `${f}: remote resource`);
  }
  // The wasm core is placed by the bundle step (Task 16) from core/pkg.
  assert.deepEqual([...new Set(missing)], ["core/signal_web_core.js"]);
});

function bootRenderer() {
  const { document, window } = parseHTML(RENDERER_SRCDOC);
  const script = document.querySelector("script").textContent;
  const parent = {};
  const listeners = [];
  const win = { parent, addEventListener: (t, fn) => { if (t === "message") listeners.push(fn); } };
  const run = vm.runInThisContext(`(function (window, document) {\n${script}\n})`);
  run(win, document);
  const ch = new MessageChannel();
  const actions = [];
  ch.port1.onmessage = (e) => actions.push(e.data);
  const deliver = (source, ports) => listeners.forEach((fn) => fn({ source, ports, data: { t: "port" } }));
  return { document, window, ch, actions, deliver, parent, close: () => { ch.port1.close(); ch.port2.close(); } };
}

test("renderer_srcdoc_runs_and_renders_payloads_as_text", async () => {
  const r = bootRenderer();
  try {
    const stray = new MessageChannel();
    r.deliver({}, [stray.port2]); // not from the parent: ignored
    stray.port1.postMessage({ t: "screen", screen: "chats" });
    await tick();
    assert.equal(r.document.querySelector(".chats"), null);
    stray.port1.close();

    r.deliver(r.parent, [r.ch.port2]);
    const send = (u) => r.ch.port1.postMessage(u);
    send({ t: "screen", screen: "chats" });
    send({ t: "screen", screen: "nope" });
    send({ t: "conversations", items: XSS_PAYLOADS.map((p, i) => ({ id: `c${i}`, kind: "direct", title: p, lastTs: i, unread: 1, autoKeep: false })) });
    await tick();
    assert.ok(r.document.querySelector(".chats"), "chats screen shown");
    const rows = r.document.querySelectorAll("button.conv");
    assert.equal(rows.length, 30);
    rows[0].dispatchEvent(new r.window.Event("click")); // newest first: c29
    await tick();
    // Opening an unread conversation also marks it read.
    // (The pictures request for the rows follows; it is checked in render.test.mjs.)
    assert.deepEqual(r.actions.filter((a) => a.t !== "pictures" && a.t !== "voiceSlot").slice(-2), [{ t: "openConversation", id: "c29" }, { t: "markRead", convId: "c29" }]);
    send({ t: "messages", convId: "c29", append: true,
      items: XSS_PAYLOADS.map((p, i) => ({ id: `m${i}`, convId: "c29", sender: "a", ts: i, body: p, outgoing: i % 2 === 0, status: "sent", attachments: [] })) });
    send({ t: "messages", convId: "c29", append: true, items: [{ id: "bad", convId: "c29" }] }); // invalid: dropped
    await tick();
    const bodies = r.document.querySelectorAll(".msg .body");
    assert.equal(bodies.length, 30);
    for (const [i, b] of [...bodies].entries()) assert.equal(b.textContent, XSS_PAYLOADS[i]);
    // The trusted SVGs are the theme toggle's icon, the notifications bell and the composer's Attach paperclip (built
    // by the renderer, not from payloads): exactly those icons, with exactly their shapes.
    // Any other SVG, even inside the toggle or the Attach button, fails.
    const all = [...r.document.querySelectorAll("svg")];
    const clips = all.filter((s) => s.getAttribute("data-icon") === "attach");
    assert.equal(clips.length, 1, "one Attach icon");
    const [clip] = clips;
    assert.equal(clip.parentElement, r.document.querySelector(".composer .attach"), "the Attach button's own child");
    assert.equal(clip.parentElement.children.length, 1, "nothing else in the Attach button");
    assert.deepEqual([...clip.children].map((c) => c.tagName.toLowerCase()), ["path"]);
    assert.equal(clip.children[0].children.length, 0);
    const bells = all.filter((s) => ["bell", "bell-off", "bell-name", "bell-message"].includes(s.getAttribute("data-icon")));
    assert.equal(bells.length, 1, "one bell icon");
    const [bell] = bells;
    assert.equal(bell.parentElement, r.document.querySelector(".side-head .notify-toggle"), "the switch's own child");
    assert.equal(bell.parentElement.children.length, 1, "nothing else in the switch");
    assert.deepEqual([...bell.children].map((c) => c.tagName.toLowerCase()), ["path"], "the bell is a single path");
    assert.equal(bell.children[0].children.length, 0);
    const icons = all.filter((s) => s !== clip && s !== bell);
    assert.equal(icons.length, 1, "only the theme toggle icon");
    const [icon] = icons;
    assert.equal(icon.parentElement, r.document.querySelector(".side-head .theme-toggle"), "the toggle's own child");
    assert.equal(icon.parentElement.children.length, 1, "nothing else in the toggle");
    const kind = icon.getAttribute("data-icon");
    assert.ok(kind === "sun" || kind === "moon", `data-icon=${kind}`);
    const shapes = [...icon.children].map((c) => c.tagName.toLowerCase());
    assert.deepEqual(shapes, kind === "sun" ? ["circle", ...Array(8).fill("line")] : ["path"], "the icon's shapes only");
    for (const c of icon.children) assert.equal(c.children.length, 0, "shapes have no children");
    const tags = new Set([...r.document.querySelectorAll("*")].filter((e) => ![icon, clip, bell].includes(e) && ![icon, clip, bell].includes(e.parentElement)).map((e) => e.tagName));
    for (const t of ["IMG", "SVG", "IFRAME", "A", "OBJECT", "EMBED", "VIDEO", "AUDIO", "DETAILS", "BASE", "LINK", "TEMPLATE", "MATH"]) {
      assert.ok(!tags.has(t), `no ${t} element`);
    }
    assert.equal(r.document.querySelectorAll("script").length, 1, "only the renderer's own script");
    for (const e of r.document.querySelectorAll("*")) {
      assert.ok(!e.getAttributeNames().some((a) => /^on/i.test(a)), `${e.tagName} has an inline handler`);
    }
    const link = r.document.querySelector(".msg .body button.link");
    link.dispatchEvent(new r.window.Event("click"));
    await tick();
    assert.equal(r.actions.at(-1).t, "openLink");
  } finally {
    r.close();
  }
});

test("renderer_retry_posts_one_action_and_asks_for_a_new_code", async () => {
  const r = bootRenderer();
  try {
    r.deliver(r.parent, [r.ch.port2]);
    const send = (u) => r.ch.port1.postMessage(u);
    send({ t: "screen", screen: "pair" });
    send({ t: "pairSas", sas: "123456" });
    await tick();
    assert.ok(r.document.body.textContent.includes("123456"));
    assert.equal(r.document.querySelectorAll("input").length, 0, "no inputs on the pair screen");
    send({ t: "pairSas", sas: "12345x" }); // invalid: ignored, never rendered
    await tick();
    assert.ok(!r.document.body.textContent.includes("12345x"));
    send({ t: "pairState", state: "closed", reason: "terminated" });
    await tick();
    const btn = [...r.document.querySelectorAll("button")].find((b) => b.textContent === "Connect again");
    btn.dispatchEvent(new r.window.Event("click"));
    btn.dispatchEvent(new r.window.Event("click"));
    await tick();
    assert.deepEqual(r.actions, [{ t: "retryPair" }]);
    assert.match(r.document.body.textContent, /Connect to your vault/);
  } finally {
    r.close();
  }
});

test("renderer_draws_qr", async () => {
  const r = bootRenderer();
  try {
    r.deliver(r.parent, [r.ch.port2]);
    r.ch.port1.postMessage({ t: "screen", screen: "link" });
    await tick();
    r.document.querySelector(".card button.secondary").dispatchEvent(new r.window.Event("click"));
    await tick();
    assert.deepEqual(r.actions.at(-1), { t: "startLinking", deviceName: "signal-web", withHistory: true, historyDays: 45 });
    const modules = Array.from({ length: 25 }, (_, y) => Array.from({ length: 25 }, (_, x) => x === y));
    r.ch.port1.postMessage({ t: "qr", size: 25, modules });
    await tick();
    assert.equal(r.document.querySelectorAll(".qr > div").length, 625);
    assert.equal(r.document.querySelectorAll(".qr > .q1").length, 25);
  } finally {
    r.close();
  }
});

// A sandboxed iframe without allow-forms blocks form submission before the
// submit event fires: the renderer must not depend on <form>.
test("renderer_creates_no_forms", async () => {
  const r = bootRenderer();
  try {
    r.deliver(r.parent, [r.ch.port2]);
    const send = (u) => r.ch.port1.postMessage(u);
    for (const screen of ["pair", "link", "chats"]) {
      send({ t: "screen", screen });
      if (screen === "chats") {
        send({ t: "conversations", items: [{ id: "c1", kind: "direct", title: "A", lastTs: 1, unread: 0, autoKeep: false }] });
        await tick();
        r.document.querySelector("button.conv").dispatchEvent(new r.window.Event("click"));
      }
      await tick();
      assert.equal(r.document.querySelectorAll("form").length, 0, `${screen}: <form> present`);
    }
    // Send works by button click and by Enter
    const ta = r.document.querySelector(".composer textarea");
    ta.value = "hello";
    r.document.querySelector(".composer button.send").dispatchEvent(new r.window.Event("click"));
    await tick();
    assert.deepEqual(r.actions.at(-1), { t: "sendText", convId: "c1", text: "hello", token: r.actions.at(-1).token });
    assert.match(r.actions.at(-1).token, /^[0-9a-f]{32}$/);
    assert.equal(ta.value, "");
    ta.value = "again";
    const enter = new r.window.Event("keydown");
    enter.key = "Enter";
    ta.dispatchEvent(enter);
    await tick();
    assert.deepEqual(r.actions.at(-1), { t: "sendText", convId: "c1", text: "again", token: r.actions.at(-1).token });
    assert.match(r.actions.at(-1).token, /^[0-9a-f]{32}$/);
  } finally {
    r.close();
  }
});

test("index_pages_allow_cover_and_resize_content_for_the_keyboard", () => {
  const want = "width=device-width, initial-scale=1, viewport-fit=cover, interactive-widget=resizes-content";
  const metas = (html) => [...html.matchAll(/<meta\s+name="viewport"\s+content="([^"]*)"\s*\/?>/g)].map((m) => m[1]);
  const app = readFileSync(join(BUILD, "index-app.html"), "utf8");
  const web = readFileSync(join(BUILD, "..", "..", "web", "index.html"), "utf8");
  assert.deepEqual(metas(app), [want], "index-app.html");
  assert.deepEqual(metas(web), [want], "web/index.html");
  // The renderer's own document keeps its viewport.
  assert.deepEqual(metas(RENDERER_SRCDOC), ["width=device-width, initial-scale=1"]);
});

test("index_pages_link_the_manifest_and_theme_colour", () => {
  const app = readFileSync(join(BUILD, "index-app.html"), "utf8");
  const web = readFileSync(join(BUILD, "..", "..", "web", "index.html"), "utf8");
  for (const [name, html] of [["index-app.html", app], ["web/index.html", web]]) {
    assert.equal([...html.matchAll(/<link\s+rel="manifest"\s+href="\/manifest\.webmanifest">/g)].length, 1, name);
    assert.equal([...html.matchAll(/<meta\s+name="theme-color"\s+content="#121417">/g)].length, 1, name);
    assert.deepEqual([...html.matchAll(/<title>([^<]*)<\/title>/g)].map((m) => m[1]), ["signal-web"], name);
  }
});

test("renderer_csp_allows_blob_media_only", async () => {
  const m = RENDERER_SRCDOC.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/);
  assert.ok(m, "CSP meta present");
  const dirs = m[1].split(";").map((d) => d.trim()).filter(Boolean).map((d) => d.split(/\s+/));
  const names = dirs.map((d) => d[0]);
  // In order: media-src right after img-src, everything else as before.
  assert.deepEqual(names, ["default-src", "script-src", "style-src", "img-src", "media-src", "connect-src", "form-action",
    "base-uri", "require-trusted-types-for", "trusted-types", "webrtc"]);
  const get = (k) => dirs.find((d) => d[0] === k).slice(1).join(" ");
  assert.equal(get("media-src"), "blob:");
  assert.equal(get("img-src"), "blob:");
  assert.equal(get("default-src"), "'none'");
  assert.equal(get("connect-src"), "'none'");
  assert.equal(get("form-action"), "'none'");
  assert.equal(get("base-uri"), "'none'");
  assert.equal(get("require-trusted-types-for"), "'script'");
  assert.equal(get("trusted-types"), "'none'");
  assert.equal(get("webrtc"), "'block'");
  assert.match(get("script-src"), /^'sha256-[A-Za-z0-9+/]+=*'$/);
  assert.match(get("style-src"), /^'sha256-[A-Za-z0-9+/]+=*'$/);
  // The function builds the same list.
  const { rendererDocument } = await import("../build.mjs");
  const { csp } = rendererDocument("1", "a{}");
  assert.match(csp, /; img-src blob:; media-src blob:; connect-src 'none';/);
});
