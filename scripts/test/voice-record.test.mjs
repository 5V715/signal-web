// SPDX-License-Identifier: AGPL-3.0-only
// The shell's voice recorder in real headless Chrome with a fake microphone
// (--use-fake-device-for-media-stream; the permission is set over CDP): ui/build served by a
// local http server with the bundle's own headers (buildHeaders: CSP, Trusted Types,
// Permissions-Policy microphone=(self), COOP/COEP). A test page imports ./voice.js and records
// through the real AudioWorklet and Desktop's LAME build; a sandboxed iframe made as the shell
// makes the renderer's shows that the renderer gets no microphone.
// Needs ui/build (`npm run --prefix ui build`) and Chrome, so it only runs with BUNDLE_E2E=1.
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { existsSync, readFileSync, statSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import { createHash } from "node:crypto";
import { browser, findChrome, sleep } from "./chrome.mjs";
import { buildHeaders, TT_SRCDOC_POLICY } from "../bundle-tools.mjs";

const ROOT = new URL("../../", import.meta.url).pathname;
const BUILD = join(ROOT, "ui", "build");
const skip = process.env.BUNDLE_E2E === "1" ? false : "set BUNDLE_E2E=1 (needs ui/build and Chrome)";

const sha256Source = (s) => "'sha256-" + createHash("sha256").update(s, "utf8").digest("base64") + "'";

/** The iframe's only script: what it may do with the microphone, posted to the parent. */
const FRAME_SCRIPT = `(async () => {
  const fp = document.permissionsPolicy ?? document.featurePolicy;
  const allows = fp ? fp.allowsFeature("microphone") : null;
  let gum;
  try {
    const s = await navigator.mediaDevices.getUserMedia({ audio: true });
    s.getTracks().forEach((t) => t.stop());
    gum = "granted";
  } catch (e) { gum = e && e.name ? e.name : String(e); }
  parent.postMessage({ allows, gum, hasMediaDevices: !!navigator.mediaDevices }, "*");
})();`;

/** The shell's headers, with the iframe's script as the "renderer" hash. */
const HEADERS = buildHeaders({ scriptHash: sha256Source(FRAME_SCRIPT), styleHash: sha256Source(""), trustedTypesPolicy: TT_SRCDOC_POLICY });

const VOICE_PAGE_JS = `import { VoiceRecorder, browserVoiceEnv } from "./voice.js";
import { scriptUrl } from "./script-url.js";
const b64 = (u8) => { let s = ""; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s); };
window.record = async (ms) => {
  const base = browserVoiceEnv(window);
  let ctx = null, stream = null;
  const env = { ...base,
    newContext: () => (ctx = base.newContext()),
    getUserMedia: async () => (stream = await base.getUserMedia()) };
  const peaks = [];
  const r = new VoiceRecorder(env, (p) => peaks.push(p), () => {});
  const started = await r.start();
  if (started !== "recording") return { started };
  const runningState = ctx.state;
  await new Promise((res) => setTimeout(res, ms));
  const res = await r.stop();
  await new Promise((res2) => setTimeout(res2, 200));
  return { started, supported: base.supported(), runningState, rate: ctx.sampleRate, ctxState: ctx.state,
    tracks: stream.getTracks().map((t) => t.readyState), peaks,
    result: res && { bytes: b64(new Uint8Array(res.bytes)), waveform: res.waveform, durationS: res.durationS } };
};
window.denied = async () => {
  const base = browserVoiceEnv(window);
  let ctx = null;
  const r = new VoiceRecorder({ ...base, newContext: () => (ctx = base.newContext()) }, () => {}, () => {});
  const started = await r.start();
  await new Promise((res) => setTimeout(res, 200));
  return { started, ctxState: ctx && ctx.state };
};
window.refusals = async () => {
  const out = {};
  const ctx = new AudioContext();
  for (const [k, u] of [["other", "./other.js"], ["absolute", new URL("./voice-worklet.js", location.href).href], ["query", "./voice-worklet.js?x"]]) {
    try { await ctx.audioWorklet.addModule(scriptUrl(u)); out[k] = "loaded"; } catch (e) { out[k] = e.name; }
  }
  // script-src 'self': a worklet from a data: or blob: URL never loads either.
  try { await ctx.audioWorklet.addModule("data:text/javascript,"); out.data = "loaded"; } catch (e) { out.data = e.name; }
  const blob = URL.createObjectURL(new Blob([""], { type: "text/javascript" }));
  try { await ctx.audioWorklet.addModule(blob); out.blob = "loaded"; } catch (e) { out.blob = e.name; }
  await ctx.close();
  return out;
};
window.ready = 1;
`;

const FRAME_PAGE_JS = `const tt = trustedTypes.createPolicy(${JSON.stringify(TT_SRCDOC_POLICY)}, { createHTML: (s) => s });
const f = document.createElement("iframe");
f.setAttribute("sandbox", "allow-scripts");
f.setAttribute("allow", "microphone 'none'");
window.addEventListener("message", (e) => { if (e.source === f.contentWindow) window.frameResult = e.data; });
f.srcdoc = tt.createHTML(${JSON.stringify(`<script>${FRAME_SCRIPT}</script>`)});
document.body.appendChild(f);
window.topMic = async () => {
  const fp = document.permissionsPolicy ?? document.featurePolicy;
  let gum;
  try { const s = await navigator.mediaDevices.getUserMedia({ audio: true }); s.getTracks().forEach((t) => t.stop()); gum = "granted"; }
  catch (e) { gum = e.name; }
  return { allows: fp ? fp.allowsFeature("microphone") : null, gum };
};
`;

const PAGES = {
  "/voice-e2e.html": '<!doctype html><meta charset="utf-8"><script type="module" src="./voice-e2e.js"></script>',
  "/voice-e2e.js": VOICE_PAGE_JS,
  "/frame-e2e.html": '<!doctype html><meta charset="utf-8"><body><script type="module" src="./frame-e2e.js"></script></body>',
  "/frame-e2e.js": FRAME_PAGE_JS,
};
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8" };

let server, base, b;

before(async () => {
  if (skip) return;
  const chrome = findChrome();
  assert.ok(chrome, "Chrome not found (CHROME_BIN, google-chrome or chromium)");
  assert.ok(existsSync(join(BUILD, "voice.js")) && existsSync(join(BUILD, "vendor", "lame", "wrapper.mjs")),
    "run npm run --prefix ui build first");
  server = http.createServer((req, res) => {
    const path = new URL(req.url, "http://x").pathname;
    let body = PAGES[path];
    if (body === undefined) {
      const file = resolve(BUILD, "." + path);
      if (file.startsWith(BUILD + "/") && existsSync(file) && statSync(file).isFile()) body = readFileSync(file);
    }
    if (body === undefined) { res.writeHead(404, { "Content-Type": "text/plain" }); res.end("not found"); return; }
    res.writeHead(200, { ...HEADERS, "Content-Type": TYPES[extname(path)] ?? "application/octet-stream", "Cache-Control": "no-store" });
    res.end(body);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;
  // The fake device; the permission is set per test (Browser.setPermission), not by the fake UI.
  b = await browser(chrome, "voice-e2e-", ["--use-fake-device-for-media-stream"]);
});

const micPermission = (setting) =>
  b.send("Browser.setPermission", { origin: base, permission: { name: "microphone" }, setting });

after(async () => {
  await b?.close();
  server?.close();
});

async function open(path) {
  await b.send("Page.navigate", { url: base + path }, b.sessionId);
  for (let i = 0; i < 100; i++) {
    if (await b.ev("window.ready === 1 || typeof window.topMic === 'function'").catch(() => false)) return;
    await sleep(100);
  }
  throw new Error(`${path} did not load`);
}

/** Evaluate as if in a click (the shell starts recording in one; the context may run then). */
async function gesture(expression) {
  const r = await b.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true, userGesture: true }, b.sessionId);
  if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails).slice(0, 800));
  return r.result.value;
}

/** MPEG audio Layer III frames (any version), walked header to header to the end. */
function mp3Frames(bytes) {
  const KBPS1 = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];
  const KBPS2 = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
  const RATES = { 3: [44100, 48000, 32000], 2: [22050, 24000, 16000], 0: [11025, 12000, 8000] };
  const frames = [];
  let i = 0;
  while (i < bytes.length) {
    assert.ok(i + 4 <= bytes.length, `truncated header at ${i}`);
    const [b0, b1, b2, b3] = bytes.subarray(i, i + 4);
    const version = (b1 >> 3) & 3;
    assert.ok(b0 === 0xff && (b1 & 0xe0) === 0xe0 && version !== 1 && ((b1 >> 1) & 3) === 1, `Layer III header at ${i}`);
    const kbps = (version === 3 ? KBPS1 : KBPS2)[b2 >> 4];
    const rate = RATES[version][(b2 >> 2) & 3];
    assert.ok(kbps && rate, `bitrate and rate at ${i}`);
    const len = Math.floor(((version === 3 ? 144 : 72) * kbps * 1000) / rate) + ((b2 >> 1) & 1);
    frames.push({ version, rate, mono: (b3 >> 6) === 3, len });
    i += len;
  }
  assert.equal(i, bytes.length, "the last frame ends at the end");
  return frames;
}

/** What Desktop's LAME build (the vendored copy, run in node) puts out for this input rate. */
async function lameOutput(inputRate) {
  const { Encoder } = await import("../../web/vendor/lame/index.mjs");
  const e = new Encoder({ q: 7, sampleRate: inputRate, bitRate: 90 });
  const out = [];
  for (let n = 0; n < inputRate; n += 1024) out.push(...e.encode(new Float32Array(1024).fill(0.1)));
  out.push(...e.flush());
  e.getLametagFrame();
  const [f] = mp3Frames(new Uint8Array(out));
  return { version: f.version, rate: f.rate };
}

test("chrome_records_a_desktop_format_mp3_in_the_shell", { skip, timeout: 120_000 }, async () => {
  await micPermission("granted");
  await open("/voice-e2e.html");
  const r = await gesture("window.record(2000)");
  assert.equal(r.started, "recording", JSON.stringify(r));
  assert.equal(r.supported, true);
  assert.equal(r.runningState, "running", "the context runs (made inside the click)");
  const bytes = new Uint8Array(Buffer.from(r.result.bytes, "base64"));
  const frames = mp3Frames(bytes);
  assert.ok(frames.length > 20, `${frames.length} frames`);
  const want = await lameOutput(r.rate);
  assert.ok(frames.every((f) => f.mono && f.version === want.version && f.rate === want.rate),
    `mono, ${JSON.stringify(want)} for a ${r.rate} Hz context: ${JSON.stringify(frames[1])}`);
  if (r.rate >= 32_000) assert.ok(frames.every((f) => f.version === 3 && f.rate === 32_000), "MPEG-1 Layer III, 32 kHz");
  const first = Buffer.from(bytes.subarray(0, frames[0].len));
  assert.ok((first.includes("Xing") || first.includes("Info")) && first.includes("LAME"), "the LAME tag frame is first");
  assert.ok(Math.abs(r.result.durationS - 2) <= 0.2, `duration ${r.result.durationS}`);
  assert.ok(r.result.waveform.length >= 1 && r.result.waveform.length <= 100, `waveform ${r.result.waveform.length}`);
  assert.ok(r.result.waveform.every((v) => Number.isInteger(v) && v >= 0 && v <= 255));
  assert.ok(r.peaks.length >= 10 && r.peaks.length <= 21, `${r.peaks.length} levels in 2 s (one per 100 ms)`);
  // Nothing runs afterwards: the microphone track ended, the context closed.
  assert.deepEqual([...new Set(r.tracks)], ["ended"]);
  assert.equal(r.ctxState, "closed");

  // Only ./voice-worklet.js (and ./worker.js) become script URLs; no data:/blob: worklet loads.
  const refused = await gesture("window.refusals()");
  assert.deepEqual(refused, { other: "TypeError", absolute: "TypeError", query: "TypeError", data: "AbortError", blob: "AbortError" });
});

test("a_denied_microphone_leaves_nothing_running_in_chrome", { skip, timeout: 60_000 }, async () => {
  await open("/voice-e2e.html");
  await micPermission("denied");
  const r = await gesture("window.denied()");
  assert.deepEqual(r, { started: "denied", ctxState: "closed" });
  // After OK the microphone works again once allowed (no context or track was left behind).
  await micPermission("granted");
  const again = await gesture("window.record(300)");
  assert.equal(again.started, "recording");
  assert.equal(again.ctxState, "closed");
});

test("the_renderer_iframe_has_no_microphone", { skip, timeout: 60_000 }, async () => {
  // The shell's own iframe gets the same attribute (headers.test.mjs reads shell.ts).
  assert.match(readFileSync(join(ROOT, "ui", "src", "shell.ts"), "utf8"), /iframe\.setAttribute\("allow", "microphone 'none'"\)/);
  await micPermission("granted");
  await open("/frame-e2e.html");
  let frame = null;
  for (let i = 0; i < 100 && !frame; i++) {
    frame = await b.ev("window.frameResult ?? null");
    if (!frame) await sleep(100);
  }
  assert.ok(frame, "the iframe reported");
  assert.equal(frame.allows, false, "microphone not allowed in the iframe");
  assert.ok(["SecurityError", "NotAllowedError"].includes(frame.gum), `getUserMedia in the iframe: ${frame.gum}`);
  const top = await gesture("window.topMic()");
  assert.deepEqual(top, { allows: true, gum: "granted" });
});
