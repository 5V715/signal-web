// SPDX-License-Identifier: AGPL-3.0-only
// Pure verification helpers shared by sw.js, the app shell and the tests.
// No DOM / service-worker globals at module level; only WebCrypto.
import * as noble from "./vendor/noble-ed25519.js";

export const PLACEHOLDER_KEY = "__RELEASE_PUBLIC_KEY__";
export const MAX_VERSION = Number.MAX_SAFE_INTEGER; // 2^53 - 1
/** Bundle signed offline by the owner's release key. */
export const CHANNEL_RELEASE = "release";
/** Bundle CI signed with a key made for that one build and thrown away: never an owner release. */
export const CHANNEL_CI = "ci-ephemeral";

const HEX64 = /^[0-9a-f]{64}$/;

export function toHex(u8) {
  let s = "";
  for (const b of u8) s += b.toString(16).padStart(2, "0");
  return s;
}

export async function sha256Hex(bytes) {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

/** Decode the pinned base64 key; throws when unset (placeholder) or not 32 bytes. */
export function decodePublicKey(b64) {
  if (typeof b64 !== "string" || b64 === PLACEHOLDER_KEY || b64 === "") {
    throw new Error("release public key is not configured");
  }
  let bin;
  try {
    bin = atob(b64);
  } catch {
    throw new Error("release public key is not valid base64");
  }
  if (bin.length !== 32) throw new Error("release public key must be 32 bytes");
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

/**
 * Verify an Ed25519 signature over the exact manifest bytes.
 * Uses WebCrypto when it supports Ed25519, otherwise vendored noble.
 * Never throws for bad input: returns false.
 */
export async function verifyManifest(bytes, sig, pubKey, opts = {}) {
  if (!(sig instanceof Uint8Array) || sig.length !== 64) return false;
  if (!(pubKey instanceof Uint8Array) || pubKey.length !== 32) return false;
  if (!(bytes instanceof Uint8Array)) return false;
  let key = null;
  if (!opts.forceNoble) {
    try {
      key = await crypto.subtle.importKey("raw", pubKey, { name: "Ed25519" }, false, ["verify"]);
    } catch {
      key = null; // Ed25519 unsupported by this WebCrypto: fall back below
    }
  }
  try {
    if (key) return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, bytes);
    return await noble.verifyAsync(sig, bytes, pubKey, { zip215: false });
  } catch {
    return false;
  }
}

const PATH_CHARS = /^[A-Za-z0-9._/-]+$/;
const HEADER_NAME = /^[A-Za-z0-9-]+$/;
const HEADER_VALUE = /^[\x20-\x7e]*$/;
// Headers the service worker must set itself or that would change body framing.
const FORBIDDEN_HEADERS = new Set([
  "content-type", "content-length", "content-encoding", "transfer-encoding", "set-cookie", "set-cookie2",
]);
export const REQUIRED_HEADERS = [
  "content-security-policy", "cross-origin-opener-policy", "cross-origin-embedder-policy",
];

function validPath(p) {
  if (!PATH_CHARS.test(p)) return false;
  if (p === "" || p.startsWith("/") || p.includes("\\") || p.includes("?") || p.includes("#")) return false;
  return p.split("/").every((seg) => seg !== "" && seg !== "." && seg !== "..");
}

/** Parse + validate manifest bytes (call only after verifyManifest). */
export function parseManifest(bytes) {
  const j = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  const isObj = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
  if (!isObj(j) || !isObj(j.files) || !isObj(j.headers)) throw new Error("malformed manifest");
  const { version, channel, signer } = j;
  if (!Number.isSafeInteger(version) || version < 0 || version > MAX_VERSION) {
    throw new Error("malformed manifest: bad version");
  }
  if (channel !== CHANNEL_RELEASE && channel !== CHANNEL_CI) throw new Error("malformed manifest: bad channel");
  if (typeof signer !== "string" || !HEX64.test(signer)) throw new Error("malformed manifest: bad signer");
  const files = Object.create(null);
  for (const [p, h] of Object.entries(j.files)) {
    if (!validPath(p)) throw new Error(`malformed manifest: bad path ${JSON.stringify(p)}`);
    if (typeof h !== "string" || !HEX64.test(h)) throw new Error("malformed manifest: bad hash");
    files[p] = h;
  }
  const headers = {};
  for (const [k, v] of Object.entries(j.headers)) {
    if (typeof v !== "string" || !HEADER_VALUE.test(v)) throw new Error("malformed manifest: bad header value");
    if (!HEADER_NAME.test(k)) throw new Error("malformed manifest: bad header name");
    if (FORBIDDEN_HEADERS.has(k.toLowerCase())) throw new Error(`malformed manifest: header ${k} not allowed`);
    headers[k] = v;
  }
  const have = new Set(Object.keys(headers).map((k) => k.toLowerCase()));
  for (const r of REQUIRED_HEADERS) {
    if (!have.has(r)) throw new Error(`malformed manifest: missing required header ${r}`);
  }
  return { version, channel, signer, files, headers };
}

export async function checkFile(path, bytes, manifest) {
  if (typeof path !== "string" || !Object.hasOwn(manifest.files, path)) return false;
  return (await sha256Hex(bytes)) === manifest.files[path];
}

/** Strictly greater; `current` null/undefined means nothing installed yet. */
export function isUpgrade(current, next) {
  if (!Number.isSafeInteger(next) || next < 0) return false;
  if (current === null || current === undefined) return true;
  return Number.isSafeInteger(current) && next > current;
}

function validRefusal(r) {
  if (r === null || typeof r !== "object") return null;
  if (r.channel !== CHANNEL_RELEASE && r.channel !== CHANNEL_CI) return null;
  if (typeof r.signer !== "string" || !/^[0-9a-f]{64}$/.test(r.signer)) return null;
  return { channel: r.channel, signer: r.signer };
}

/**
 * Ask the service worker for its verified manifests (it verified the signature
 * against the pinned key; the page never trusts the network copy).
 * Resolves to {current, staged, refusal} (parsed manifests; staged may be null;
 * refusal is the recorded signer/channel mismatch of the last refused install,
 * {channel, signer}, or null).
 */
export function requestManifests(worker, { timeoutMs = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const ch = new MessageChannel();
    const t = setTimeout(() => { ch.port1.close(); reject(new Error("service worker did not answer")); }, timeoutMs);
    ch.port1.onmessage = (e) => {
      clearTimeout(t);
      ch.port1.close();
      try {
        const d = e.data;
        resolve({
          current: parseManifest(new Uint8Array(d.current)),
          staged: d.staged ? parseManifest(new Uint8Array(d.staged)) : null,
          refusal: validRefusal(d.refusal),
        });
      } catch (err) {
        reject(err);
      }
    };
    worker.postMessage({ type: "get-manifests" }, [ch.port2]);
  });
}

/**
 * App-shell integrity watcher. Call contract (Task 15):
 *   const { current } = await requestManifests(navigator.serviceWorker.controller);
 *   watchServiceWorker(reg, current, (alert) => refuseUnlock(alert),
 *     { extraManifests: async () => { const { staged } = await requestManifests(reg.active);
 *                                     return staged ? [staged] : []; } });
 * Manifests must come from the SW (verified), never from the network.
 * Checks any installing/waiting worker present at attach time and on every
 * `updatefound`: hashes the script bytes (no-store), waits for the worker to be
 * installed (redundant = install refused: no alert; `opts.onRefused` is called
 * with {kind: "mismatch", channel, signer} when the service worker recorded a
 * signer/channel mismatch (`opts.refusalInfo()` returns it), else {kind: "failed"}),
 * then re-queries
 * extraManifests and accepts the sw.js hash of the current or a staged manifest.
 * Mismatch, fetch failure or no worker -> onAlert({type:"integrity-alert"}).
 * Limit: the browser's own update fetch can differ from ours.
 */
export function watchServiceWorker(registration, manifest, onAlert, opts = {}) {
  const fetchFn = opts.fetchFn ?? ((u, i) => fetch(u, i));
  const settleMs = opts.settleTimeoutMs ?? 60000;
  // updatefound fires before the new worker's install has staged its manifest:
  // wait until it is installed (or redundant) before comparing.
  const settle = (worker) => new Promise((resolve) => {
    const done = () => {
      if (worker.state === "redundant") resolve("redundant");
      else if (["installed", "activating", "activated"].includes(worker.state)) resolve("ready");
      else return false;
      return true;
    };
    if (typeof worker.addEventListener !== "function" || worker.state === undefined || done()) {
      resolve("ready");
      return;
    }
    const t = setTimeout(() => resolve("ready"), settleMs);
    worker.addEventListener("statechange", () => { if (done()) clearTimeout(t); });
  });
  const check = async (worker) => {
    let ok = false;
    try {
      const res = await fetchFn(worker.scriptURL, { cache: "no-store" });
      if (!res.ok) throw new Error("bad status");
      const hash = await sha256Hex(new Uint8Array(await res.arrayBuffer()));
      if ((await settle(worker)) === "redundant") { // install refused: no alert (it never takes control), but say so
        let info = null;
        try { info = (await opts.refusalInfo?.()) ?? null; } catch { /* unknown: report a plain failure */ }
        opts.onRefused?.(info ? { kind: "mismatch", channel: info.channel, signer: info.signer } : { kind: "failed" });
        opts.onChecked?.(null);
        return;
      }
      const extra = opts.extraManifests ? await opts.extraManifests() : [];
      ok = [manifest, ...extra].some((m) => m.files["sw.js"] === hash);
    } catch {
      ok = false;
    }
    if (!ok) onAlert({ type: "integrity-alert" });
    opts.onChecked?.(ok);
  };
  registration.addEventListener("updatefound", () => {
    const worker = registration.installing ?? registration.waiting;
    if (worker) check(worker);
    else { onAlert({ type: "integrity-alert" }); opts.onChecked?.(false); }
  });
  const pending = registration.installing ?? registration.waiting;
  if (pending) check(pending);
}
