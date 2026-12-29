// SPDX-License-Identifier: AGPL-3.0-only
// Shell entry (loaded by index-app.html, the page the service worker maps
// "/" to). Browser implementation of ShellEnv; logic lives in shell-app.ts.

import { acquireConnectionLock } from "./lock.mjs";
import { requestManifests, watchServiceWorker } from "./verify.mjs";
import type { BuildRefusal, Channel, ShellCommand } from "./protocol.js";
import { startShell, type ShellEnv, type WorkerPort } from "./shell-app.js";
import { mountRenderer } from "./renderer-frame.js";
import { browserNotifyEnv } from "./notifier.js";
import { browserHistoryEnv, browserLayoutEnv } from "./nav.js";
import { scriptUrl } from "./script-url.js";
import { browserVoiceEnv } from "./voice.js";
import { browserInstallStore, clearInstall } from "./install-reset.js";

// The Worker and AudioWorklet URLs: scriptUrl (./script-url.ts), policy `signal-web-script-url`.
// The renderer iframe: mountRenderer (./renderer-frame.ts), policy `signal-web-srcdoc`.

function spawnWorker(onEvent: (data: unknown) => void, onFail: () => void): WorkerPort {
  const w = new Worker(scriptUrl("./worker.js"), { type: "module", name: "signal-web-core" });
  w.onmessage = (e: MessageEvent) => onEvent(e.data);
  // The script (or a module it imports) failed to load or run, or a message could not be
  // read: no state will come, so the renderer would say "Loading..." forever.
  // The shell decides what it means (before a screen: the core did not load).
  w.onerror = () => onFail();
  w.onmessageerror = () => onFail();
  return {
    // `transfer` moves a file to send (no copy stays in the shell).
    post: (cmd: ShellCommand, transfer?: Transferable[]) => w.postMessage(cmd, transfer ?? []),
    terminate: () => w.terminate(),
  };
}

async function checkIntegrity(
  onAlert: () => void,
  onRefused: (why: BuildRefusal) => void,
): Promise<{ version: number; channel: Channel; signer: string; refused?: BuildRefusal }> {
  const sw = navigator.serviceWorker;
  // Not controlled (e.g. Shift+Reload, or SW unsupported): code is unverified.
  if (!sw?.controller) throw new Error("page is not controlled by the verifying service worker");
  const { current, refusal } = await requestManifests(sw.controller);
  const reg = await sw.getRegistration();
  if (!reg) throw new Error("no service worker registration");
  watchServiceWorker(reg, current, () => onAlert(), {
    onRefused,
    // Only the service worker knows whether an install was refused for another signer/channel.
    refusalInfo: async () => (await requestManifests(reg.active ?? sw.controller!)).refusal,
    extraManifests: async () => {
      if (!reg.active) return [];
      const { staged } = await requestManifests(reg.active);
      return staged ? [staged] : [];
    },
  });
  // A mismatch recorded before this page loaded (a periodic update check) is shown too.
  const refused: BuildRefusal | undefined = refusal ? { kind: "mismatch", ...refusal } : undefined;
  return { version: current.version, channel: current.channel, signer: current.signer, ...(refused ? { refused } : {}) };
}

function browserName(ua: string): string {
  if (/Firefox\//.test(ua)) return "Firefox";
  if (/Edg\//.test(ua)) return "Edge";
  if (/Chrome\//.test(ua)) return "Chrome";
  if (/Safari\//.test(ua)) return "Safari";
  return "Browser";
}

const env: ShellEnv = {
  doc: document,
  acquireLock: (onLost) => acquireConnectionLock(() => onLost()),
  checkIntegrity,
  spawnWorker,
  mountRenderer,
  openWindow: (url) => { window.open(url, "_blank", "noopener,noreferrer"); },
  deviceName: `signal-web (${browserName(navigator.userAgent)})`,
  // The top window's media queries decide the layout (the renderer's frame is inset by the safe areas).
  layout: browserLayoutEnv(window),
  // The top window's history: the back chain in phone and tablet (states { nav, n }, no URL).
  history: browserHistoryEnv(window),
  // The Notification API of this (top) page; absent in some browsers (then "unsupported").
  notify: browserNotifyEnv({
    Notification: (globalThis as { Notification?: unknown }).Notification, doc: document, win: window,
  }),
  // The microphone and the MP3 encoder worklet of this (top) page: voice notes, shell only.
  voice: browserVoiceEnv(window),
  // "Load new build" (the shell decides when): remove this install, then open the installer.
  resetInstall: (proceed) => clearInstall(browserInstallStore({
    serviceWorker: navigator.serviceWorker, caches: globalThis.caches, indexedDB: globalThis.indexedDB, locks: navigator.locks,
  }), proceed),
  openInstaller: () => location.replace("/"),
};

void startShell(env);
