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
  watchServiceWorker, requestManifests, PLACEHOLDER_KEY,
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
  bad({ files: {}, headers: HEADERS, version: -1 });
  bad({ files: {}, headers: HEADERS, version: 1.5 });
  bad({ files: {}, headers: HEADERS, version: 2 ** 53 });
  bad({ files: { "a": "zz" }, headers: HEADERS, version: 1 });
  bad({ files: { "../a": "0".repeat(64) }, headers: HEADERS, version: 1 });
  bad({ files: { "/a": "0".repeat(64) }, headers: HEADERS, version: 1 });
  bad({ files: {}, headers: { ...HEADERS, x: 1 }, version: 1 });
  bad({ files: {}, headers: {}, version: 1 }); // required headers missing
  bad({ files: {}, headers: { ...HEADERS, "Content-Type": "text/html" }, version: 1 });
  bad({ files: {}, headers: { ...HEADERS, "content-length": "1" }, version: 1 });
  bad({ files: {}, headers: { ...HEADERS, "Bad Name": "x" }, version: 1 });
  bad({ files: {}, headers: { ...HEADERS, "X-A": "a\r\nSet-Cookie: x" }, version: 1 });
  bad({ files: { "a b.js": "0".repeat(64) }, headers: HEADERS, version: 1 });
  bad({ files: { "a%2e.js": "0".repeat(64) }, headers: HEADERS, version: 1 });
  bad({ files: { "é.js": "0".repeat(64) }, headers: HEADERS, version: 1 });
  bad([]);
});

test("decodePublicKey_refuses_placeholder", () => {
  assert.throws(() => decodePublicKey(PLACEHOLDER_KEY), /not configured/);
  assert.throws(() => decodePublicKey(b64(new Uint8Array(31))), /32 bytes/);
  assert.equal(decodePublicKey(b64(new Uint8Array(32).fill(7))).length, 32);
});

async function watch({ served, manifest, extra, installing = null, attach = true }) {
  const alerts = [];
  const reg = new EventTarget();
  if (installing) reg.installing = installing;
  const calls = [];
  const fetchFn = async (url, init) => {
    calls.push([url, init]);
    if (served instanceof Error) throw served;
    return { ok: true, arrayBuffer: async () => served.buffer.slice(served.byteOffset, served.byteOffset + served.byteLength) };
  };
  const done = new Promise((res) => {
    watchServiceWorker(reg, manifest, (a) => alerts.push(a), { fetchFn, extraManifests: extra, onChecked: res });
  });
  if (attach) {
    reg.installing = { scriptURL: "https://x.test/sw.js" };
    reg.dispatchEvent(new Event("updatefound"));
  }
  await done;
  return { alerts, calls };
}
const mf = async (bytes) => ({ files: { "sw.js": await sha256Hex(bytes) }, headers: {}, version: 1 });

test("sw_script_hash_mismatch_alerts", async () => {
  const good = enc.encode("sw code");
  const manifest = await mf(good);
  const bad = await watch({ served: enc.encode("evil sw code"), manifest });
  assert.deepEqual(bad.alerts, [{ type: "integrity-alert" }]);
  assert.equal(bad.calls[0][0], "https://x.test/sw.js");
  assert.equal(bad.calls[0][1].cache, "no-store");
  assert.deepEqual((await watch({ served: good, manifest })).alerts, []);
});

test("sw_watch_accepts_staged_manifest_hash", async () => {
  const cur = enc.encode("old sw"), next = enc.encode("new sw");
  const manifest = await mf(cur);
  const r = await watch({ served: next, manifest, extra: async () => [await mf(next)] });
  assert.deepEqual(r.alerts, []);
  const r2 = await watch({ served: enc.encode("evil"), manifest, extra: async () => [await mf(next)] });
  assert.equal(r2.alerts.length, 1);
});

test("sw_watch_waits_for_install_before_judging", async () => {
  const cur = enc.encode("old sw"), next = enc.encode("new sw");
  const manifest = await mf(cur);
  const nextM = await mf(next);
  const worker = Object.assign(new EventTarget(), { scriptURL: "https://x.test/sw.js", state: "installing" });
  let staged = false; // the new SW stages its manifest only once its install finishes
  const alerts = [];
  const reg = new EventTarget();
  reg.installing = worker;
  const done = new Promise((res) => watchServiceWorker(reg, manifest, (a) => alerts.push(a), {
    fetchFn: async () => ({ ok: true, arrayBuffer: async () => next.buffer.slice(next.byteOffset, next.byteOffset + next.byteLength) }),
    extraManifests: async () => (staged ? [nextM] : []),
    onChecked: res,
  }));
  await new Promise((r) => setTimeout(r, 10));
  staged = true; worker.state = "installed"; worker.dispatchEvent(new Event("statechange"));
  assert.equal(await done, true);
  assert.deepEqual(alerts, []);
});

test("sw_watch_redundant_worker_no_alert", async () => {
  const worker = Object.assign(new EventTarget(), { scriptURL: "https://x.test/sw.js", state: "installing" });
  const reg = new EventTarget(); reg.installing = worker;
  const alerts = [];
  const done = new Promise((res) => watchServiceWorker(reg, { files: { "sw.js": "0".repeat(64) } }, (a) => alerts.push(a), {
    fetchFn: async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(1) }), onChecked: res,
  }));
  await new Promise((r) => setTimeout(r, 10));
  worker.state = "redundant"; worker.dispatchEvent(new Event("statechange"));
  assert.equal(await done, null);
  assert.deepEqual(alerts, []);
});

test("sw_watch_refused_install_calls_onRefused", async () => {
  const worker = Object.assign(new EventTarget(), { scriptURL: "https://x.test/sw.js", state: "installing" });
  const reg = new EventTarget(); reg.installing = worker;
  let refused = 0;
  const done = new Promise((res) => watchServiceWorker(reg, { files: { "sw.js": "0".repeat(64) } }, () => assert.fail("no alert"), {
    fetchFn: async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(1) }), onRefused: () => { refused++; }, onChecked: res,
  }));
  await new Promise((r) => setTimeout(r, 10));
  worker.state = "redundant"; worker.dispatchEvent(new Event("statechange"));
  await done;
  assert.equal(refused, 1);
});

function refusedWatcher(refusalInfo) {
  const worker = Object.assign(new EventTarget(), { scriptURL: "https://x.test/sw.js", state: "installing" });
  const reg = new EventTarget(); reg.installing = worker;
  const got = [];
  const done = new Promise((res) => watchServiceWorker(reg, { files: { "sw.js": "0".repeat(64) } }, () => assert.fail("no alert"), {
    fetchFn: async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(1) }),
    onRefused: (why) => got.push(why), refusalInfo, onChecked: res,
  }));
  return { worker, done, got };
}

test("sw_watch_refusal_with_a_recorded_mismatch_is_reported_as_a_mismatch", async () => {
  const offered = { channel: "release", signer: "ab".repeat(32) };
  const w = refusedWatcher(async () => offered);
  await new Promise((r) => setTimeout(r, 10));
  w.worker.state = "redundant"; w.worker.dispatchEvent(new Event("statechange"));
  await w.done;
  assert.deepEqual(w.got, [{ kind: "mismatch", ...offered }]);
});

test("sw_watch_refusal_without_a_recorded_mismatch_is_a_plain_failure", async () => {
  for (const info of [async () => null, async () => { throw new Error("sw gone"); }, undefined]) {
    const w = refusedWatcher(info);
    await new Promise((r) => setTimeout(r, 10));
    w.worker.state = "redundant"; w.worker.dispatchEvent(new Event("statechange"));
    await w.done;
    assert.deepEqual(w.got, [{ kind: "failed" }]);
  }
});

test("requestManifests_passes_the_recorded_refusal_through_and_validates_it", async () => {
  const { priv } = await newKeypair();
  const a = await makeRelease(priv, { "sw.js": "1" }, 1);
  const buf = (u) => u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength);
  const ask = (refusal) => requestManifests({ postMessage(_m, [port]) { port.postMessage({ current: buf(a.manifestBytes), staged: null, refusal }); } });
  const ok = { channel: "ci-ephemeral", signer: "ab".repeat(32) };
  assert.deepEqual((await ask(ok)).refusal, ok);
  assert.equal((await ask(undefined)).refusal, null);
  for (const bad of [{ channel: "x", signer: ok.signer }, { channel: "release", signer: "nothex" }, "boom", 5]) {
    assert.equal((await ask(bad)).refusal, null, JSON.stringify(bad));
  }
});

test("parseManifest_requires_a_known_channel_and_a_signer_digest", async () => {
  const { priv } = await newKeypair();
  const r = await makeRelease(priv, { "a": "x" }, 1);
  const j = JSON.parse(new TextDecoder().decode(r.manifestBytes));
  const enc2 = (o) => new TextEncoder().encode(JSON.stringify(o));
  assert.equal(parseManifest(r.manifestBytes).channel, "release");
  assert.equal(parseManifest(enc2({ ...j, channel: "ci-ephemeral" })).channel, "ci-ephemeral");
  for (const bad of [{ channel: "beta" }, { channel: undefined }, { signer: "abc" }, { signer: undefined }, { signer: "A".repeat(64) }]) {
    assert.throws(() => parseManifest(enc2({ ...j, ...bad })), /malformed manifest/);
  }
});

test("sw_watch_still_alerts_after_install_on_mismatch", async () => {
  const worker = Object.assign(new EventTarget(), { scriptURL: "https://x.test/sw.js", state: "installing" });
  const reg = new EventTarget(); reg.installing = worker;
  const alerts = [];
  const done = new Promise((res) => watchServiceWorker(reg, { files: { "sw.js": "0".repeat(64) } }, (a) => alerts.push(a), {
    fetchFn: async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(1) }), extraManifests: async () => [], onChecked: res,
  }));
  worker.state = "installed"; worker.dispatchEvent(new Event("statechange"));
  assert.equal(await done, false);
  assert.equal(alerts.length, 1);
});

test("sw_watch_checks_worker_present_at_attach", async () => {
  const manifest = await mf(enc.encode("good"));
  const r = await watch({ served: enc.encode("evil"), manifest, attach: false, installing: { scriptURL: "https://x.test/sw.js" } });
  assert.equal(r.alerts.length, 1);
});

test("sw_watch_fetch_failure_alerts", async () => {
  const r = await watch({ served: new Error("offline"), manifest: await mf(enc.encode("x")) });
  assert.equal(r.alerts[0].type, "integrity-alert");
});

test("requestManifests_returns_parsed_sw_manifests", async () => {
  const { priv } = await newKeypair();
  const a = await makeRelease(priv, { "sw.js": "1" }, 1);
  const b = await makeRelease(priv, { "sw.js": "2" }, 2);
  const buf = (u) => u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength);
  const worker = { postMessage(msg, [port]) { assert.equal(msg.type, "get-manifests"); port.postMessage({ current: buf(a.manifestBytes), staged: buf(b.manifestBytes) }); } };
  const r = await requestManifests(worker);
  assert.equal(r.current.version, 1);
  assert.equal(r.staged.version, 2);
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
  sg("manifest", dist, "--version", "7", "--channel", "release", "--pub", join(dir, "k.pub"));
  const pubB64 = sg("sign", dist, join(dir, "k.key"));
  const manifestBytes = new Uint8Array(readFileSync(join(dist, "manifest.json")));
  const sig = new Uint8Array(readFileSync(join(dist, "manifest.sig")));
  const pub = decodePublicKey(pubB64);
  assert.equal(await verifyManifest(manifestBytes, sig, pub), true);
  assert.equal(await verifyManifest(manifestBytes, sig, pub, { forceNoble: true }), true);
  const m = parseManifest(manifestBytes);
  assert.equal(m.version, 7);
  assert.equal(m.channel, "release");
  assert.equal(m.signer, await sha256Hex(pub)); // the signed fingerprint is the key's SHA-256
  assert.deepEqual(m.headers, HEADERS);
  assert.equal(await checkFile("sub/a.js", new Uint8Array(readFileSync(join(dist, "sub", "a.js"))), m), true);
});
