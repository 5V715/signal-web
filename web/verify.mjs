// SPDX-License-Identifier: AGPL-3.0-only
// Pure verification helpers shared by sw.js, the app shell and the tests.
// No DOM / service-worker globals at module level; only WebCrypto.
import * as noble from "./vendor/noble-ed25519.js";

export const PLACEHOLDER_KEY = "__RELEASE_PUBLIC_KEY__";
export const MAX_VERSION = Number.MAX_SAFE_INTEGER; // 2^53 - 1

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
    return await noble.verifyAsync(sig, bytes, pubKey);
  } catch {
    return false;
  }
}

function validPath(p) {
  if (p === "" || p.startsWith("/") || p.includes("\\") || p.includes("?") || p.includes("#")) return false;
  return p.split("/").every((seg) => seg !== "" && seg !== "." && seg !== "..");
}

/** Parse + validate manifest bytes (call only after verifyManifest). */
export function parseManifest(bytes) {
  const j = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  const isObj = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
  if (!isObj(j) || !isObj(j.files) || !isObj(j.headers)) throw new Error("malformed manifest");
  const { version } = j;
  if (!Number.isSafeInteger(version) || version < 0 || version > MAX_VERSION) {
    throw new Error("malformed manifest: bad version");
  }
  const files = Object.create(null);
  for (const [p, h] of Object.entries(j.files)) {
    if (!validPath(p)) throw new Error(`malformed manifest: bad path ${JSON.stringify(p)}`);
    if (typeof h !== "string" || !HEX64.test(h)) throw new Error("malformed manifest: bad hash");
    files[p] = h;
  }
  const headers = {};
  for (const [k, v] of Object.entries(j.headers)) {
    if (typeof v !== "string") throw new Error("malformed manifest: bad header");
    headers[k] = v;
  }
  return { version, files, headers };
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

/**
 * App-shell integrity watcher: when the browser finds a new service worker
 * script, hash it (no-store) and compare to the signed manifest entry.
 * Any mismatch or fetch failure -> onAlert({type:"integrity-alert"}).
 * Limit: the browser's own update fetch can differ from ours (a server that
 * serves different bytes to different requests); see docs.
 */
export function watchServiceWorker(registration, manifest, onAlert, opts = {}) {
  const fetchFn = opts.fetchFn ?? ((u, i) => fetch(u, i));
  const expected = manifest.files["sw.js"];
  registration.addEventListener("updatefound", async () => {
    let ok = false;
    try {
      const worker = registration.installing ?? registration.waiting ?? registration.active;
      const res = await fetchFn(worker.scriptURL, { cache: "no-store" });
      if (!res.ok) throw new Error("bad status");
      ok = (await sha256Hex(new Uint8Array(await res.arrayBuffer()))) === expected;
    } catch {
      ok = false;
    }
    if (!ok) onAlert({ type: "integrity-alert" });
    opts.onChecked?.(ok);
  });
}
