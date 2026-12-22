// SPDX-License-Identifier: AGPL-3.0-only
// scripts/check-image-files.sh against a fake `docker` whose "image" is a
// directory: the image may hold the relay, the bundle's files and the
// precompressed .br/.gz siblings of those files, and nothing else.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const ROOT = new URL("../../", import.meta.url).pathname;
const SCRIPT = join(ROOT, "scripts", "check-image-files.sh");

function setup() {
  const t = mkdtempSync(join(tmpdir(), "image-files-"));
  const bin = join(t, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "docker"), [
    "#!/usr/bin/env bash",
    "case \"$1\" in",
    "  create) echo fake ;;",
    "  export) cd \"$FAKE_IMAGE\" && tar -cf - * ;;", // like docker export: no ./ prefix
    "  rm) ;;",
    "  *) exit 9 ;;",
    "esac",
    "",
  ].join("\n"));
  chmodSync(join(bin, "docker"), 0o755);
  const dist = join(t, "dist");
  const image = join(t, "image");
  const put = (root, f) => { mkdirSync(dirname(join(root, f)), { recursive: true }); writeFileSync(join(root, f), "x"); };
  for (const f of ["index.html", "sw.js", "manifest.json", "manifest.sig", ".headers.json", "core/signal_web_core_bg.wasm"]) {
    put(dist, f);
    put(image, `srv/signal-web/${f}`);
  }
  put(image, "relay");
  for (const f of ["core/signal_web_core_bg.wasm.br", "core/signal_web_core_bg.wasm.gz", "index.html.br"]) {
    put(image, `srv/signal-web/${f}`);
  }
  const run = () => spawnSync(SCRIPT, ["img", dist], {
    encoding: "utf8",
    env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, FAKE_IMAGE: image },
  });
  return { image, put, run };
}

test("image_files_allows_siblings_of_bundle_files", () => {
  const { run } = setup();
  const r = run();
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /image holds 10 files/);
});

test("image_files_refuses_a_sibling_without_its_bundle_file", () => {
  const s = setup();
  s.put(s.image, "srv/signal-web/extra.js.gz");
  const r = s.run();
  assert.notEqual(r.status, 0);
  assert.match(r.stdout, /extra\.js\.gz/);
});

test("image_files_needs_the_wasm_siblings", () => {
  for (const f of ["core/signal_web_core_bg.wasm.br", "core/signal_web_core_bg.wasm.gz"]) {
    const s = setup();
    rmSync(join(s.image, "srv/signal-web", f));
    const r = s.run();
    assert.notEqual(r.status, 0, f);
    assert.match(r.stdout, /precompressed/, f);
  }
});

test("image_files_refuses_anything_else", () => {
  for (const f of ["srv/signal-web/extra.js", "etc/passwd", "srv/signal-web/key.pem"]) {
    const s = setup();
    s.put(s.image, f);
    const r = s.run();
    assert.notEqual(r.status, 0, f);
  }
});
