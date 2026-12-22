// SPDX-License-Identifier: AGPL-3.0-only
// tools/precompress (run by the Dockerfile on the verified bundle): its .br/.gz
// siblings are deterministic and decode, with node's own zlib (an independent
// brotli and gzip implementation), to the original bytes the signed manifest
// hashes. Runs `cargo run -p precompress`.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { brotliDecompressSync, gunzipSync } from "node:zlib";

const ROOT = new URL("../../", import.meta.url).pathname;
const precompress = (dir) =>
  spawnSync("cargo", ["run", "--quiet", "--locked", "-p", "precompress", "--", dir], { cwd: ROOT, encoding: "utf8" });

const listFiles = (d) => {
  const out = [];
  const walk = (p) => { for (const f of readdirSync(p)) { const q = join(p, f); if (statSync(q).isDirectory()) walk(q); else out.push(relative(d, q)); } };
  walk(d);
  return out.sort();
};

function sampleBundle(dir) {
  mkdirSync(join(dir, "core"), { recursive: true });
  const js = Array.from({ length: 3000 }, (_, i) => `export const v${i} = "value ${i % 41}";\n`).join("");
  writeFileSync(join(dir, "index.html"), `<!doctype html><title>t</title>${"<p>hello</p>".repeat(200)}`);
  writeFileSync(join(dir, "shell.js"), js);
  // wasm-like: a header, then pseudo-random but compressible bytes.
  const wasm = Buffer.alloc(200_000);
  let x = 1;
  for (let i = 0; i < wasm.length; i++) { x = (x * 1103515245 + 12345) & 0x7fffffff; wasm[i] = (x >> 16) & 0x0f; }
  Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]).copy(wasm);
  writeFileSync(join(dir, "core", "signal_web_core_bg.wasm"), wasm);
  writeFileSync(join(dir, "manifest.sig"), Buffer.alloc(64, 7));
  writeFileSync(join(dir, ".headers.json"), JSON.stringify({ "X-A": "1".repeat(500) }));
}

test("precompressed_siblings_are_deterministic_and_decode_to_the_original", () => {
  const t = mkdtempSync(join(tmpdir(), "precompress-"));
  const a = join(t, "a");
  const b = join(t, "b");
  sampleBundle(a);
  cpSync(a, b, { recursive: true });
  const before = listFiles(a);
  for (const d of [a, b]) {
    const r = precompress(d);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^core\/signal_web_core_bg\.wasm: raw 200000 gz \d+ br \d+$/m);
    assert.match(r.stdout, /^total: raw \d+ gz \d+ br \d+$/m);
  }
  const after = listFiles(a);
  assert.deepEqual(after, listFiles(b));
  const originals = ["core/signal_web_core_bg.wasm", "index.html", "shell.js"];
  assert.deepEqual(
    after,
    [...before, ...originals.flatMap((f) => [`${f}.br`, `${f}.gz`])].sort(),
    "siblings for the compressible files only (not manifest.sig, not dotfiles)",
  );
  for (const f of originals) {
    const orig = readFileSync(join(a, f));
    for (const ext of ["br", "gz"]) {
      const ca = readFileSync(join(a, `${f}.${ext}`));
      assert.ok(ca.equals(readFileSync(join(b, `${f}.${ext}`))), `${f}.${ext} identical across runs`);
      assert.ok(ca.length < orig.length, `${f}.${ext} is smaller`);
      const decoded = ext === "br" ? brotliDecompressSync(ca) : gunzipSync(ca);
      assert.ok(decoded.equals(orig), `${f}.${ext} decodes to the original`);
    }
    const gz = readFileSync(join(a, `${f}.gz`));
    assert.equal(gz[3], 0, `${f}.gz: no file name or other optional header field`);
    assert.equal(gz.readUInt32LE(4), 0, `${f}.gz: mtime 0`);
  }
  // A second run over its own output refuses (no stale or foreign siblings).
  const again = precompress(a);
  assert.notEqual(again.status, 0);
  assert.match(again.stderr, /already/);
});
