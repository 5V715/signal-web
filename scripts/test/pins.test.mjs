// SPDX-License-Identifier: AGPL-3.0-only
// Build tools in the path of an owner-signed bundle are pinned: exact versions, not "latest".
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const ROOT = new URL("../../", import.meta.url).pathname;
const read = (p) => readFileSync(join(ROOT, p), "utf8");
const workflows = readdirSync(join(ROOT, ".github/workflows")).filter((f) => f.endsWith(".yml")).map((f) => `.github/workflows/${f}`);
const lines = (p) => read(p).split("\n").map((l, i) => [i + 1, l]).filter(([, l]) => !l.trim().startsWith("#"));

test("every_cargo_install_is_locked_and_names_an_exact_version", () => {
  for (const p of [...workflows, "scripts/bundle.sh", "scripts/install-build-tools.sh", "Dockerfile"]) {
    for (const [n, l] of lines(p)) {
      if (!/cargo install\b/.test(l)) continue;
      assert.match(l, /--locked/, `${p}:${n} must use --locked`);
      assert.match(l, /--version "?\$?\{?[A-Za-z0-9_.]+\}?"?/, `${p}:${n} must pin --version`);
    }
  }
});

test("wasm_pack_and_wasm_bindgen_are_installed_only_by_the_pinned_script", () => {
  for (const p of workflows) {
    for (const [n, l] of lines(p)) assert.doesNotMatch(l, /cargo install\s+wasm-/, `${p}:${n}: use scripts/install-build-tools.sh`);
  }
  for (const p of [".github/workflows/ci.yml", ".github/workflows/release.yml"]) {
    assert.match(read(p), /scripts\/install-build-tools\.sh/, `${p} installs the pinned tools`);
  }
  const s = read("scripts/install-build-tools.sh");
  assert.match(s, /^WASM_PACK_VERSION=\d+\.\d+\.\d+$/m);
  assert.match(s, /^RUST_VERSION=\d+\.\d+\.\d+$/m);
  assert.match(s, /wasm-bindgen-cli/);
});

test("the_pinned_wasm_bindgen_cli_is_the_version_in_cargo_lock", () => {
  // The script derives it from Cargo.lock, so the CLI always matches the crate.
  const s = read("scripts/install-build-tools.sh");
  assert.match(s, /Cargo\.lock/);
  assert.match(read("Cargo.lock"), /name = "wasm-bindgen"\nversion = "\d+\.\d+\.\d+"/);
});

test("setup_protoc_is_pinned_to_an_exact_version", () => {
  for (const p of workflows) {
    const t = read(p);
    for (const m of t.matchAll(/setup-protoc@[^\n]*\n\s*with:\n\s*version: "([^"]+)"/g)) {
      assert.match(m[1], /^\d+\.\d+(\.\d+)?$/, `${p}: protoc ${m[1]} (an exact release such as 30.2, not 30.x)`);
    }
  }
});

test("the_release_build_runs_on_a_pinned_runner_image", () => {
  assert.doesNotMatch(read(".github/workflows/release.yml"), /ubuntu-latest/);
});

test("the_wasm_build_does_not_download_a_wasm_opt", () => {
  assert.match(read("core/Cargo.toml"), /wasm-opt = false/);
});

test("manual_release_image_runs_only_on_the_release_dist_branch", () => {
  const t = read(".github/workflows/release.yml");
  assert.match(t, /\[ "\$\{GITHUB_REF\}" = "refs\/heads\/release-dist\/\$tag" \]/);
  assert.match(t, /scripts\/check-image-tag-free\.sh/);
});

// Desktop's @signalapp/lame (packages/lame @ 2ad75a9d), vendored byte for byte (web/vendor/README.md).
test("vendored_lame_matches_its_pinned_hashes", () => {
  const PINS = {
    "web/vendor/lame/index.mjs": "95f893d25765e68dc88fe4209efe4796b7373d5b3f6ed178f5df9362b247dad8",
    "web/vendor/lame/wrapper.mjs": "90a0aad263fecc5ff3a53177bfe8c036696dbafdcf00d80288d04e4c6e03768d",
  };
  const readme = read("web/vendor/README.md");
  for (const [p, sha] of Object.entries(PINS)) {
    assert.equal(createHash("sha256").update(readFileSync(join(ROOT, p))).digest("hex"), sha, p);
    assert.ok(readme.includes(sha), `web/vendor/README.md records ${p}'s sha256`);
  }
  for (const f of ["LICENSE", "acknowledgments.md"]) {
    assert.ok(readFileSync(join(ROOT, "web/vendor/lame", f)).length > 0, `web/vendor/lame/${f}`);
  }
  // Plain JS, no eval: the shell CSP gives the worklet nothing else.
  const w = read("web/vendor/lame/wrapper.mjs");
  assert.doesNotMatch(w, /\beval\s*\(|new Function|\bimportScripts\b|\bfetch\s*\(/);
});
