// SPDX-License-Identifier: AGPL-3.0-only
// Asserts the built wasm core's stack (node, no dependencies):
//   node scripts/check-wasm-stack.mjs <core/pkg/signal_web_core_bg.wasm> [min bytes, default 8 MiB]
//
// The stack size is the initial value of the `__stack_pointer` global:
// rust-lld places the stack first (below the data) and the stack pointer
// starts at its top, so its initial value is the stack size. That layout is
// checked too: every active data segment must start at or above the
// initial pointer (with the data first, the pointer would be the data end
// plus the stack size, and could pass with a smaller stack). The global is found by its name in the `name`
// section; a module without global names (stripped) falls back to the
// first defined mutable i32 global, which is where LLVM puts it (and how
// wasm-bindgen finds it). Exit 1 when it is below the minimum or cannot be
// read. `WebAssembly.Module` validates the bytes first, but it exposes no
// global initialisers, so they are read from the binary here.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const MIN_STACK = 8 * 1024 * 1024;

class Reader {
  constructor(bytes, pos = 0, end = bytes.length) {
    this.b = bytes;
    this.p = pos;
    this.end = end;
  }
  byte() {
    if (this.p >= this.end) throw new Error("truncated wasm");
    return this.b[this.p++];
  }
  u32() {
    let result = 0;
    let shift = 0;
    for (;;) {
      const x = this.byte();
      result += (x & 0x7f) * 2 ** shift;
      if ((x & 0x80) === 0) break;
      shift += 7;
      if (shift > 28) throw new Error("bad LEB128");
    }
    return result;
  }
  i32() {
    let result = 0n;
    let shift = 0n;
    let x;
    do {
      x = this.byte();
      result |= BigInt(x & 0x7f) << shift;
      shift += 7n;
      if (shift > 35n) throw new Error("bad LEB128");
    } while (x & 0x80);
    if (x & 0x40) result -= 1n << shift;
    return BigInt.asIntN(32, result);
  }
  bytes(n) {
    if (this.p + n > this.end) throw new Error("truncated wasm");
    const out = this.b.subarray(this.p, this.p + n);
    this.p += n;
    return out;
  }
  name() {
    return new TextDecoder("utf-8", { fatal: true }).decode(this.bytes(this.u32()));
  }
  skipLimits() {
    const flags = this.byte();
    this.u32();
    if (flags & 1) this.u32();
  }
}

const I32 = 0x7f;

/** The `__stack_pointer` global of `bytes`: `{ value, how }` (how: "name" or "position"). */
export function stackPointerInit(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  new WebAssembly.Module(u8); // throws on anything that is not valid wasm
  const r = new Reader(u8, 8);
  let imported = 0;
  /** @type {{ type: number, mutable: boolean, init: bigint | null }[]} */
  const globals = [];
  /** @type {Map<number, string>} */
  const names = new Map();
  /** The lowest offset of an active data segment (none: null). */
  let lowestData = null;
  while (r.p < u8.length) {
    const id = r.byte();
    const size = r.u32();
    const s = new Reader(u8, r.p, r.p + size);
    r.p += size;
    if (id === 2) {
      for (let n = s.u32(); n > 0; n--) {
        s.name();
        s.name();
        const kind = s.byte();
        if (kind === 0) s.u32();
        else if (kind === 1) {
          s.byte();
          s.skipLimits();
        } else if (kind === 2) s.skipLimits();
        else if (kind === 3) {
          s.byte();
          s.byte();
          imported++;
        } else if (kind === 4) {
          s.byte();
          s.u32();
        } else throw new Error(`unknown import kind ${kind}`);
      }
    } else if (id === 6) {
      for (let n = s.u32(); n > 0; n--) {
        const type = s.byte();
        const mutable = s.byte() === 1;
        // A constant expression: only `i32.const <v> end` is read; any
        // other initialiser is skipped up to its `end`.
        let init = null;
        const op = s.byte();
        if (op === 0x41) {
          init = s.i32();
          if (s.byte() !== 0x0b) init = null;
        }
        if (init === null) while (s.byte() !== 0x0b);
        globals.push({ type, mutable, init });
      }
    } else if (id === 11) {
      for (let n = s.u32(); n > 0; n--) {
        const flags = s.u32();
        if (flags === 1) {
          s.bytes(s.u32());
          continue;
        }
        if (flags === 2) s.u32();
        else if (flags !== 0) throw new Error(`unknown data segment kind ${flags}`);
        // An active segment: its offset must be a constant to be compared.
        if (s.byte() !== 0x41) throw new Error("data segment offset is not an i32.const");
        const at = Number(BigInt.asUintN(32, s.i32()));
        if (s.byte() !== 0x0b) throw new Error("data segment offset is not an i32.const");
        s.bytes(s.u32());
        lowestData = lowestData === null ? at : Math.min(lowestData, at);
      }
    } else if (id === 0 && s.name() === "name") {
      while (s.p < s.end) {
        const sub = s.byte();
        const len = s.u32();
        if (sub === 7) {
          const g = new Reader(u8, s.p, s.p + len);
          for (let n = g.u32(); n > 0; n--) {
            const idx = g.u32();
            names.set(idx, g.name());
          }
        }
        s.p += len;
      }
    }
  }
  let index = -1;
  let how;
  for (const [idx, name] of names) {
    if (name === "__stack_pointer") {
      index = idx - imported;
      how = "name";
    }
  }
  if (how === undefined) {
    if (names.size > 0) throw new Error("no __stack_pointer among the named globals");
    index = globals.findIndex((g) => g.type === I32 && g.mutable);
    how = "position";
  }
  const g = globals[index];
  if (!g) throw new Error("no __stack_pointer global (imported or missing)");
  if (g.type !== I32 || !g.mutable || g.init === null) {
    throw new Error("__stack_pointer is not a mutable i32 with an i32.const initialiser");
  }
  const value = Number(BigInt.asUintN(32, g.init));
  // The stack must come first (below all data): only then is the initial
  // pointer, the stack's top, the stack's size.
  if (lowestData !== null && lowestData < value) {
    throw new Error(`data segment below the stack pointer (${lowestData} < ${value}): the stack does not come first`);
  }
  return { value, how };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [file, min] = process.argv.slice(2);
  if (!file) {
    console.error("usage: check-wasm-stack.mjs <file.wasm> [min bytes]");
    process.exit(2);
  }
  const want = min === undefined ? MIN_STACK : Number(min);
  try {
    const { value, how } = stackPointerInit(readFileSync(file));
    console.log(`wasm-stack: initial __stack_pointer ${value} (found by ${how}), minimum ${want}`);
    if (value < want) {
      console.error(`wasm stack too small: ${value} < ${want}`);
      process.exit(1);
    }
  } catch (e) {
    console.error(`wasm stack check failed: ${e.message}`);
    process.exit(1);
  }
}
