// SPDX-License-Identifier: AGPL-3.0-only
// scripts/check-wasm-stack.mjs: the CI's check of the built wasm core's stack
// (the initial `__stack_pointer`), on modules assembled here.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { stackPointerInit, MIN_STACK } from "../check-wasm-stack.mjs";

const ROOT = new URL("../../", import.meta.url).pathname;
const SCRIPT = join(ROOT, "scripts/check-wasm-stack.mjs");

const uleb = (n) => {
  const out = [];
  do {
    let b = n & 0x7f;
    n = Math.floor(n / 128);
    if (n) b |= 0x80;
    out.push(b);
  } while (n);
  return out;
};
const sleb = (v) => {
  let n = BigInt(v);
  const out = [];
  for (;;) {
    const b = Number(n & 0x7fn);
    n >>= 7n;
    if ((n === 0n && !(b & 0x40)) || (n === -1n && b & 0x40)) {
      out.push(b);
      return out;
    }
    out.push(b | 0x80);
  }
};
const str = (s) => [...uleb(Buffer.byteLength(s)), ...Buffer.from(s)];
const section = (id, body) => [id, ...uleb(body.length), ...body];

/**
 * A module with `globals` (`{ init, mutable = true }`, i32), `importGlobal`
 * (one imported immutable i32 global first) and `names` (global index → name;
 * none: no name section).
 */
function module({ globals, importGlobal = false, names = null, data = null }) {
  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  if (importGlobal) out.push(...section(2, [1, ...str("env"), ...str("g"), 3, 0x7f, 0]));
  // A memory (1 page minimum, up to 512 pages) when there is data.
  if (data) out.push(...section(5, [1, 1, 1, ...uleb(512)]));
  const gs = globals.flatMap(({ init, mutable = true }) => [0x7f, mutable ? 1 : 0, 0x41, ...sleb(init), 0x0b]);
  out.push(...section(6, [...uleb(globals.length), ...gs]));
  if (data) {
    // `data`: active segments at these offsets (one byte each), and
    // `"passive"` entries for passive ones.
    const segs = data.flatMap((d) =>
      d === "passive" ? [1, 1, 0x2a] : [0, 0x41, ...sleb(d), 0x0b, 1, 0x2a],
    );
    out.push(...section(11, [...uleb(data.length), ...segs]));
  }
  if (names) {
    const entries = Object.entries(names).flatMap(([i, n]) => [...uleb(Number(i)), ...str(n)]);
    const sub = [...uleb(Object.keys(names).length), ...entries];
    out.push(...section(0, [...str("name"), 7, ...uleb(sub.length), ...sub]));
  }
  return new Uint8Array(out);
}

test("the_stack_pointer_is_found_by_its_name", () => {
  const m = module({
    globals: [{ init: 1 }, { init: MIN_STACK }],
    names: { 0: "other", 1: "__stack_pointer" },
  });
  assert.deepEqual(stackPointerInit(m), { value: MIN_STACK, how: "name" });
});

test("imported_globals_shift_the_index_space", () => {
  const m = module({
    importGlobal: true,
    globals: [{ init: 7 }, { init: 2 * MIN_STACK }],
    names: { 0: "imported", 2: "__stack_pointer" },
  });
  assert.deepEqual(stackPointerInit(m), { value: 2 * MIN_STACK, how: "name" });
});

test("a_stripped_module_falls_back_to_the_first_mutable_i32_global", () => {
  const m = module({ globals: [{ init: 5, mutable: false }, { init: 1048576 }, { init: MIN_STACK }] });
  assert.deepEqual(stackPointerInit(m), { value: 1048576, how: "position" });
});

test("named_globals_without_a_stack_pointer_or_invalid_wasm_fail", () => {
  assert.throws(() => stackPointerInit(module({ globals: [{ init: MIN_STACK }], names: { 0: "x" } })), /no __stack_pointer/);
  assert.throws(() => stackPointerInit(new Uint8Array([0, 0x61, 0x73, 0x6d, 2, 0, 0, 0])));
});

test("the_cli_fails_below_8_mib_and_passes_at_it", () => {
  const dir = mkdtempSync(join(tmpdir(), "wasm-stack-"));
  try {
    const run = (init) => {
      const f = join(dir, `m${init}.wasm`);
      writeFileSync(f, module({ globals: [{ init }], names: { 0: "__stack_pointer" } }));
      return spawnSync(process.execPath, [SCRIPT, f], { encoding: "utf8" });
    };
    const ok = run(MIN_STACK);
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stdout, /initial __stack_pointer 8388608 \(found by name\)/);
    const small = run(1048576); // rust-lld's default
    assert.equal(small.status, 1);
    assert.match(small.stderr, /wasm stack too small: 1048576 < 8388608/);
    const missing = spawnSync(process.execPath, [SCRIPT, join(dir, "none.wasm")], { encoding: "utf8" });
    assert.equal(missing.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the_stack_must_come_before_every_active_data_segment", () => {
  const sp = { 0: "__stack_pointer" };
  // Stack first (rust-lld's layout): the data starts at the stack's top.
  const first = module({ globals: [{ init: MIN_STACK }], names: sp, data: [MIN_STACK, MIN_STACK + 4096, "passive"] });
  assert.equal(stackPointerInit(first).value, MIN_STACK);
  // Data first: the pointer is data end + stack, not the stack size.
  const after = module({ globals: [{ init: MIN_STACK + 1024 }], names: sp, data: [1024, "passive"] });
  assert.throws(() => stackPointerInit(after), /data segment below the stack pointer/);
  // No active data: nothing to compare.
  const none = module({ globals: [{ init: MIN_STACK }], names: sp, data: ["passive"] });
  assert.equal(stackPointerInit(none).value, MIN_STACK);
});

test("bundle_sh_checks_the_release_core_right_after_wasm_pack", () => {
  const sh = readFileSync(join(ROOT, "scripts/bundle.sh"), "utf8").split("\n");
  const build = sh.findIndex((l) => l.includes("wasm-pack build core --target web --release"));
  assert.ok(build > 0);
  assert.match(sh[build + 1], /node "\$ROOT\/scripts\/check-wasm-stack\.mjs" "\$PKG\/signal_web_core_bg\.wasm"/);
});

test("the_wasm_job_checks_the_built_core_right_after_the_build", () => {
  const ci = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
  const build = ci.indexOf("wasm-pack build core --target web --release");
  const check = ci.indexOf("node scripts/check-wasm-stack.mjs core/pkg/signal_web_core_bg.wasm");
  assert.ok(build > 0, "the wasm job builds the core");
  assert.ok(check > build, "the stack check runs on that build's output");
  assert.ok(check < ci.indexOf("scripts/bundle.sh"), "before the bundle is made from it");
});
