// SPDX-License-Identifier: AGPL-3.0-only
// End-to-end run of scripts/bundle.sh with SKIP_WASM=1 (stub core), a throwaway
// key, then `signer sign` + `signer verify`. Slow (npm ci, tsc, cargo), so it
// only runs with BUNDLE_E2E=1 (CI: wasm job).
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { parseManifest } from "../../web/verify.mjs";

const ROOT = new URL("../../", import.meta.url).pathname;
const BUNDLE = join(ROOT, "scripts", "bundle.sh");
const skip = process.env.BUNDLE_E2E === "1" ? false : "set BUNDLE_E2E=1 (needs npm, cargo; slow)";

const run = (cmd, args, env = {}) => spawnSync(cmd, args, { cwd: ROOT, encoding: "utf8", env: { ...process.env, ...env } });
const signer = (...args) => {
  const r = run("cargo", ["run", "--quiet", "--locked", "-p", "signer", "--", ...args]);
  assert.equal(r.status, 0, `signer ${args.join(" ")}: ${r.stderr}`);
  return r.stdout.trim();
};

function stubPkg(dir) {
  mkdirSync(join(dir, "snippets", "signal-web-core-0123", "js"), { recursive: true });
  writeFileSync(join(dir, "signal_web_core.js"), [
    "import { idbGet } from './snippets/signal-web-core-0123/js/idb.js';",
    "export class Client {}",
    "export function qrMatrix() {}",
    "export default async function init() { return new URL('signal_web_core_bg.wasm', import.meta.url); }",
    "",
  ].join("\n"));
  writeFileSync(join(dir, "snippets", "signal-web-core-0123", "js", "idb.js"), "export function idbGet() {}\n");
  writeFileSync(join(dir, "signal_web_core_bg.wasm"), Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]));
  writeFileSync(join(dir, "signal_web_core.d.ts"), "export {};\n");
  writeFileSync(join(dir, "signal_web_core_bg.wasm.d.ts"), "export {};\n");
  writeFileSync(join(dir, "package.json"), "{}\n");
  writeFileSync(join(dir, ".gitignore"), "*\n");
}

const listFiles = (d) => {
  const out = [];
  const walk = (p) => { for (const f of readdirSync(p)) { const q = join(p, f); if (statSync(q).isDirectory()) walk(q); else out.push(relative(d, q)); } };
  walk(d);
  return out.sort();
};

test("bundle_sh_refuses_bad_inputs_before_building", { skip }, () => {
  const t = mkdtempSync(join(tmpdir(), "bundle-bad-"));
  const env = { SKIP_WASM: "1", CORE_PKG: join(t, "pkg") };
  let r = run(BUNDLE, [join(t, "o1"), "1"], { ...env, RELEASE_PUB: join(t, "absent.pub") });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /not found/);
  writeFileSync(join(t, "short.pub"), Buffer.alloc(31));
  r = run(BUNDLE, [join(t, "o2"), "1"], { ...env, RELEASE_PUB: join(t, "short.pub") });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /exactly 32 bytes/);
  writeFileSync(join(t, "ok.pub"), Buffer.alloc(32, 1));
  mkdirSync(join(t, "full"));
  writeFileSync(join(t, "full", "stale.js"), "");
  r = run(BUNDLE, [join(t, "full"), "1"], { ...env, RELEASE_PUB: join(t, "ok.pub") });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /not empty/);
  r = run(BUNDLE, [join(t, "o3"), "v1"], { ...env, RELEASE_PUB: join(t, "ok.pub") });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /non-negative integer/);
  // Channels: an owner release is >= 1, a CI build is exactly 0, nothing else.
  r = run(BUNDLE, [join(t, "o5"), "0"], { ...env, RELEASE_PUB: join(t, "ok.pub") });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /owner release needs version >= 1/);
  r = run(BUNDLE, [join(t, "o6"), "1"], { ...env, RELEASE_PUB: join(t, "ok.pub"), BUNDLE_CHANNEL: "ci-ephemeral" });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /ci-ephemeral bundle has version 0/);
  r = run(BUNDLE, [join(t, "o7"), "0"], { ...env, RELEASE_PUB: join(t, "ok.pub"), BUNDLE_CHANNEL: "beta" });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /must be release or ci-ephemeral/);
  r = run(BUNDLE, [join(t, "o4"), "1"], { SKIP_WASM: "1", CORE_PKG: "", RELEASE_PUB: join(t, "ok.pub") });
  assert.notEqual(r.status, 0);
});

test("bundle_sh_builds_a_signable_dist", { skip, timeout: 600_000 }, () => {
  const t = mkdtempSync(join(tmpdir(), "bundle-e2e-"));
  const pkg = join(t, "pkg");
  mkdirSync(pkg);
  stubPkg(pkg);
  const pubB64 = signer("keygen", join(t, "release"));
  const out = join(t, "dist");
  const r = run(BUNDLE, [out, "42"], { SKIP_WASM: "1", CORE_PKG: pkg, RELEASE_PUB: join(t, "release.pub") });
  assert.equal(r.status, 0, r.stderr.slice(-4000));

  const files = listFiles(out);
  for (const f of ["index.html", "bootstrap.js", "sw.js", "index-app.html", "shell.js", "shell-app.js", "shell.css",
    "worker.js", "worker-logic.js", "protocol.js", "renderer-bundle.js", "verify.mjs", "lock.mjs",
    "vendor/noble-ed25519.js", "vendor/LICENSE-noble-ed25519", "voice.js", "voice-worklet.js", "script-url.js",
    "voice-strip.js", "voice-controller.js", "renderer-frame.js", "playback.js", "install-reset.js",
    "vendor/lame/index.mjs", "vendor/lame/wrapper.mjs", "vendor/lame/LICENSE", "vendor/lame/acknowledgments.md",
    "core/signal_web_core.js",
    "core/signal_web_core_bg.wasm", "core/snippets/signal-web-core-0123/js/idb.js", ".headers.json", "manifest.json"]) {
    assert.ok(files.includes(f), `missing ${f}`);
  }
  for (const f of files) {
    assert.ok(!/(^|\/)(sw-src\.mjs|release\.mjs|build-sw\.mjs|package(-lock)?\.json|.*\.d\.ts|\.gitignore|renderer-csp\.json)$/.test(f), `must not ship ${f}`);
    assert.ok(!f.startsWith("test/") && !f.startsWith("renderer/"), `must not ship ${f}`);
  }

  const sw = readFileSync(join(out, "sw.js"), "utf8");
  assert.ok(sw.includes(`const RELEASE_PUBLIC_KEY_B64 = "${pubB64}";`), "pinned key injected");
  assert.doesNotThrow(() => new vm.Script(sw));

  const manifest = parseManifest(new Uint8Array(readFileSync(join(out, "manifest.json"))));
  // The installable app's files are signed bundle files, byte for byte the committed ones.
  for (const f of ["manifest.webmanifest", "icons/icon-192.png", "icons/icon-512.png", "icons/icon-maskable-512.png"]) {
    assert.ok(files.includes(f), `missing ${f}`);
    assert.ok(Object.hasOwn(manifest.files, f), `${f} not in manifest.json files`);
    assert.ok(readFileSync(join(out, f)).equals(readFileSync(join(ROOT, "web", f))), `${f} differs from web/${f}`);
  }
  // The vendored MP3 encoder is signed byte for byte as committed (web/vendor/README.md pins it).
  for (const f of ["index.mjs", "wrapper.mjs", "LICENSE", "acknowledgments.md"]) {
    assert.ok(Object.hasOwn(manifest.files, `vendor/lame/${f}`), `vendor/lame/${f} not in manifest.json files`);
    assert.ok(readFileSync(join(out, "vendor/lame", f)).equals(readFileSync(join(ROOT, "web/vendor/lame", f))), `vendor/lame/${f}`);
  }
  assert.equal(manifest.version, 42);
  assert.equal(manifest.channel, "release");
  assert.equal(manifest.signer, createHash("sha256").update(readFileSync(join(t, "release.pub"))).digest("hex"));
  assert.deepEqual(Object.keys(manifest.files).sort(), files.filter((f) => f !== ".headers.json" && f !== "manifest.json"));
  const csp = JSON.parse(readFileSync(join(ROOT, "ui", "build", "renderer-csp.json"), "utf8"));
  assert.ok(manifest.headers["Content-Security-Policy"].includes(csp.scriptHash));
  assert.ok(manifest.headers["Content-Security-Policy"].includes(csp.styleHash));

  signer("sign", out, join(t, "release.key"));
  assert.equal(signer("verify", out, join(t, "release.pub")), "OK");
  assert.ok(existsSync(join(out, "manifest.sig")));
});

// The relay serves <file>.br / <file>.gz as encodings of <file> and never under
// their own names, so the signed bundle itself may hold no such file (the
// Dockerfile adds the siblings after `signer verify`).
test("bundle_sh_refuses_a_br_or_gz_file", { skip, timeout: 600_000 }, () => {
  for (const name of ["x.js.br", "y.js.GZ"]) {
    const t = mkdtempSync(join(tmpdir(), "bundle-br-"));
    const pkg = join(t, "pkg");
    mkdirSync(pkg);
    stubPkg(pkg);
    writeFileSync(join(pkg, "snippets", "signal-web-core-0123", "js", name), "x");
    writeFileSync(join(t, "ok.pub"), Buffer.alloc(32, 1));
    const r = run(BUNDLE, [join(t, "dist"), "1"], { SKIP_WASM: "1", CORE_PKG: pkg, RELEASE_PUB: join(t, "ok.pub") });
    assert.notEqual(r.status, 0, name);
    assert.match(r.stderr, /\.br or \.gz file/, name);
  }
});
