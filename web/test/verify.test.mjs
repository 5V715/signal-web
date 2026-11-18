// SPDX-License-Identifier: AGPL-3.0-only
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  verifyManifest, parseManifest, checkFile, isUpgrade, decodePublicKey,
  watchServiceWorker, PLACEHOLDER_KEY,
} from "../verify.mjs";
import { newKeypair, makeRelease, sha256Hex, b64, HEADERS } from "./helpers.mjs";

const enc = new TextEncoder();

test("verify_accepts_signed_manifest", async () => {
  const { priv, pub } = await newKeypair();
  const r = await makeRelease(priv, { "index.html": "hi" }, 3);
  assert.equal(await verifyManifest(r.manifestBytes, r.sig, pub), true);
  // also via the noble fallback
  assert.equal(await verifyManifest(r.manifestBytes, r.sig, pub, { forceNoble: true }), true);
  const m = parseManifest(r.manifestBytes);
  assert.equal(m.version, 3);
  assert.deepEqual({ ...m.files }, r.files);
  assert.deepEqual(m.headers, HEADERS);
});

test("verify_rejects_wrong_key", async () => {
  const a = await newKeypair();
  const b = await newKeypair();
  const r = await makeRelease(a.priv, { "a": "x" }, 1);
  assert.equal(await verifyManifest(r.manifestBytes, r.sig, b.pub), false);
  assert.equal(await verifyManifest(r.manifestBytes, r.sig, b.pub, { forceNoble: true }), false);
});

test("verify_rejects_tampered_manifest_and_bad_lengths", async () => {
  const { priv, pub } = await newKeypair();
  const r = await makeRelease(priv, { "a": "x" }, 1);
  const bad = r.manifestBytes.slice(); bad[bad.length - 3] ^= 1;
  assert.equal(await verifyManifest(bad, r.sig, pub), false);
  assert.equal(await verifyManifest(r.manifestBytes, r.sig.slice(0, 63), pub), false);
  assert.equal(await verifyManifest(r.manifestBytes, r.sig, pub.slice(0, 31)), false);
});

test("checkFile_rejects_modified_bytes", async () => {
  const { priv } = await newKeypair();
  const r = await makeRelease(priv, { "app.js": "console.log(1)" }, 1);
  const m = parseManifest(r.manifestBytes);
  assert.equal(await checkFile("app.js", r.bodies["app.js"], m), true);
  assert.equal(await checkFile("app.js", enc.encode("console.log(2)"), m), false);
  assert.equal(await checkFile("other.js", r.bodies["app.js"], m), false);
  assert.equal(await checkFile("toString", enc.encode(""), m), false);
});

test("downgrade_rejected", () => {
  assert.equal(isUpgrade(5, 6), true);
  assert.equal(isUpgrade(5, 5), false);
  assert.equal(isUpgrade(5, 4), false);
  assert.equal(isUpgrade(null, 1), true);
  assert.equal(isUpgrade(undefined, 0), true);
  assert.equal(isUpgrade(1, NaN), false);
  assert.equal(isUpgrade(1, "2"), false);
});

test("parseManifest_rejects_malformed", () => {
  const bad = (o) => assert.throws(() => parseManifest(enc.encode(typeof o === "string" ? o : JSON.stringify(o))));
  bad("not json");
  bad({ files: {}, headers: {} });
  bad({ files: {}, headers: {}, version: -1 });
  bad({ files: {}, headers: {}, version: 1.5 });
  bad({ files: {}, headers: {}, version: 2 ** 53 });
  bad({ files: { "a": "zz" }, headers: {}, version: 1 });
  bad({ files: { "../a": "0".repeat(64) }, headers: {}, version: 1 });
  bad({ files: { "/a": "0".repeat(64) }, headers: {}, version: 1 });
  bad({ files: {}, headers: { x: 1 }, version: 1 });
  bad([]);
});

test("decodePublicKey_refuses_placeholder", () => {
  assert.throws(() => decodePublicKey(PLACEHOLDER_KEY), /not configured/);
  assert.throws(() => decodePublicKey(b64(new Uint8Array(31))), /32 bytes/);
  assert.equal(decodePublicKey(b64(new Uint8Array(32).fill(7))).length, 32);
});

test("sw_script_hash_mismatch_alerts", async () => {
  const good = enc.encode("sw code");
  const manifest = { files: { "sw.js": await sha256Hex(good) }, headers: {}, version: 1 };
  const run = async (served) => {
    const alerts = [];
    const reg = new EventTarget();
    reg.installing = { scriptURL: "https://x.test/sw.js" };
    const calls = [];
    const fetchFn = async (url, init) => {
      calls.push([url, init]);
      return { ok: true, arrayBuffer: async () => served.buffer.slice(served.byteOffset, served.byteOffset + served.byteLength) };
    };
    const done = new Promise((res) => {
      watchServiceWorker(reg, manifest, (a) => { alerts.push(a); res(); }, { fetchFn, onChecked: res });
    });
    reg.dispatchEvent(new Event("updatefound"));
    await done;
    return { alerts, calls };
  };
  const bad = await run(enc.encode("evil sw code"));
  assert.deepEqual(bad.alerts, [{ type: "integrity-alert" }]);
  assert.equal(bad.calls[0][0], "https://x.test/sw.js");
  assert.equal(bad.calls[0][1].cache, "no-store");
  const ok = await run(good);
  assert.deepEqual(ok.alerts, []);
});

test("sw_watch_fetch_failure_alerts", async () => {
  const manifest = { files: { "sw.js": "0".repeat(64) }, headers: {}, version: 1 };
  const reg = new EventTarget();
  reg.installing = { scriptURL: "https://x.test/sw.js" };
  const alerts = [];
  const done = new Promise((res) =>
    watchServiceWorker(reg, manifest, (a) => { alerts.push(a); res(); }, {
      fetchFn: async () => { throw new Error("offline"); },
    }));
  reg.dispatchEvent(new Event("updatefound"));
  await done;
  assert.equal(alerts[0].type, "integrity-alert");
});

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const haveCargo = spawnSync("cargo", ["--version"]).status === 0;
test("manifest_signed_by_cargo_signer_verifies", { skip: haveCargo ? false : "cargo not available; skipping cross-check with tools/signer" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "sw-signer-"));
  const dist = join(dir, "dist");
  mkdirSync(join(dist, "sub"), { recursive: true });
  writeFileSync(join(dist, "index.html"), "<html>");
  writeFileSync(join(dist, "sub", "a.js"), "export {}");
  writeFileSync(join(dist, ".headers.json"), JSON.stringify(HEADERS));
  const sg = (...a) => {
    const r = spawnSync("cargo", ["run", "-q", "-p", "signer", "--", ...a], { cwd: root, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return r.stdout.trim();
  };
  sg("keygen", join(dir, "k"));
  sg("manifest", dist, "--version", "7");
  const pubB64 = sg("sign", dist, join(dir, "k.key"));
  const manifestBytes = new Uint8Array(readFileSync(join(dist, "manifest.json")));
  const sig = new Uint8Array(readFileSync(join(dist, "manifest.sig")));
  const pub = decodePublicKey(pubB64);
  assert.equal(await verifyManifest(manifestBytes, sig, pub), true);
  assert.equal(await verifyManifest(manifestBytes, sig, pub, { forceNoble: true }), true);
  const m = parseManifest(manifestBytes);
  assert.equal(m.version, 7);
  assert.deepEqual(m.headers, HEADERS);
  assert.equal(await checkFile("sub/a.js", new Uint8Array(readFileSync(join(dist, "sub", "a.js"))), m), true);
});
