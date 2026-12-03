// SPDX-License-Identifier: AGPL-3.0-only
import { webcrypto } from "node:crypto";

const enc = new TextEncoder();
export const b64 = (u8) => Buffer.from(u8).toString("base64");
export const hex = (u8) => Buffer.from(u8).toString("hex");

export async function sha256Hex(bytes) {
  return hex(new Uint8Array(await webcrypto.subtle.digest("SHA-256", bytes)));
}

export async function newKeypair() {
  const kp = await webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pub = new Uint8Array(await webcrypto.subtle.exportKey("raw", kp.publicKey));
  return { priv: kp.privateKey, pub };
}

export async function sign(priv, bytes) {
  return new Uint8Array(await webcrypto.subtle.sign({ name: "Ed25519" }, priv, bytes));
}

// Canonical JSON: sorted keys, no whitespace (same shape as tools/signer).
export function canonical(files, headers, version, channel, signer) {
  const sorted = (o) => Object.fromEntries(Object.entries(o).sort(([a], [b]) => (a < b ? -1 : 1)));
  return enc.encode(
    JSON.stringify({ channel, files: sorted(files), headers: sorted(headers), signer, version }),
  );
}

/** SHA-256 hex of the public key belonging to an (extractable) private key. */
export async function fingerprintOf(priv) {
  const jwk = await webcrypto.subtle.exportKey("jwk", priv);
  return sha256Hex(new Uint8Array(Buffer.from(jwk.x, "base64url")));
}

export const HEADERS = {
  "Content-Security-Policy": "default-src 'none'; script-src 'self'",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=()",
};

// Build a signed release: contents {path: string}.
export async function makeRelease(priv, contents, version, headers = HEADERS, { channel = "release", signer } = {}) {
  const files = {};
  const bodies = {};
  for (const [p, s] of Object.entries(contents)) {
    bodies[p] = enc.encode(s);
    files[p] = await sha256Hex(bodies[p]);
  }
  const manifestBytes = canonical(files, headers, version, channel, signer ?? (await fingerprintOf(priv)));
  const sig = await sign(priv, manifestBytes);
  return { manifestBytes, sig, bodies, files };
}
