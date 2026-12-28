// SPDX-License-Identifier: AGPL-3.0-only
// Headless Chrome over CDP for the BUNDLE_E2E tests (renderer-layout, pwa-install): find the
// binary, start it on a throwaway profile with no background network traffic, and drive one page.
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** CHROME_BIN, else google-chrome / chromium on PATH; null if none. */
export function findChrome() {
  if (process.env.CHROME_BIN) return process.env.CHROME_BIN;
  for (const c of ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"]) {
    const r = spawnSync("sh", ["-c", `command -v ${c}`], { encoding: "utf8" });
    if (r.status === 0 && r.stdout.trim()) return r.stdout.trim();
  }
  return null;
}

/**
 * Headless Chrome over CDP on a fresh profile, one page target (`sessionId`); a frame that runs
 * out of process (the sandboxed renderer iframe) is auto-attached (`hasChild`, `ev(…, true)`).
 * `extraArgs`: more Chrome switches (voice-record: the fake microphone; sparkle:
 * --force-prefers-reduced-motion, which reaches every frame).
 */
export async function browser(chrome, prefix = "chrome-e2e-", extraArgs = []) {
  const prof = mkdtempSync(join(tmpdir(), prefix));
  // --no-sandbox: CI runners (and root) may not allow Chrome's user-namespace sandbox; the
  // browser only ever loads this repo's own build from 127.0.0.1. No network beyond that: no
  // component updater, sync, first-run or reporting traffic from the fresh profile.
  const args = ["--headless=new", "--no-sandbox", "--disable-background-networking", "--disable-component-update",
    "--no-first-run", "--no-default-browser-check", "--disable-sync", "--disable-domain-reliability",
    "--metrics-recording-only", "--remote-debugging-port=0", "--user-data-dir=" + prof, ...extraArgs, "about:blank"];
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
      // The out-of-process frame is the child; a worker or worklet the page starts (the voice
      // recorder's AudioWorklet) is not.
      if (d.params.targetInfo?.type === "iframe") child = d.params.sessionId;
      void send("Runtime.runIfWaitingForDebugger", {}, d.params.sessionId).catch(() => {});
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
