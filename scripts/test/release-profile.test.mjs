// SPDX-License-Identifier: AGPL-3.0-only
// The release profile (the wasm core via wasm-pack --release, the relay, the
// signer): one codegen unit and fat LTO for a smaller, faster core, and never a
// lower opt-level (the core's crypto runs in the browser on every message).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const toml = readFileSync(new URL("../../Cargo.toml", import.meta.url), "utf8");

function section(name) {
  const lines = toml.split("\n");
  const start = lines.findIndex((l) => l.trim() === `[${name}]`);
  if (start < 0) return null;
  const out = {};
  for (const l of lines.slice(start + 1)) {
    if (/^\s*\[/.test(l)) break;
    const m = /^\s*([A-Za-z0-9_-]+)\s*=\s*(.+?)\s*(#.*)?$/.exec(l);
    if (m) out[m[1]] = m[2];
  }
  return out;
}

test("release_profile_has_lto_and_one_codegen_unit", () => {
  const p = section("profile.release");
  assert.ok(p, "[profile.release] in the workspace Cargo.toml");
  assert.equal(p.lto, "true");
  assert.equal(p["codegen-units"], "1");
  // opt-level 3 is cargo's release default; "s"/"z"/0-2 would slow the crypto.
  assert.ok(p["opt-level"] === undefined || p["opt-level"] === "3", `opt-level ${p["opt-level"]}`);
  assert.equal(p.debug, undefined, "no debug info in release");
});

const read = (p) => readFileSync(new URL(`../../${p}`, import.meta.url), "utf8");

test("dockerfile_takes_lto_from_the_profile_and_still_strips", () => {
  const d = read("Dockerfile");
  assert.doesNotMatch(d, /CARGO_PROFILE_RELEASE_(LTO|CODEGEN_UNITS)/, "one source of truth: Cargo.toml");
  assert.match(d, /CARGO_PROFILE_RELEASE_STRIP=true/);
});

test("ci_fails_without_the_encoded_wasm_size_line", () => {
  const ci = read(".github/workflows/ci.yml");
  assert.ok(
    ci.includes("grep -qE '^wasm-size-encoded: raw [0-9]+ gz [0-9]+ br [0-9]+$' <<< \"$encoded\""),
    "ci.yml checks the captured precompress output",
  );
});
