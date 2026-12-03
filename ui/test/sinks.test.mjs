// SPDX-License-Identifier: AGPL-3.0-only
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "scripts", "check-sinks.sh");
const run = (dir) => spawnSync("bash", [SCRIPT, ...(dir ? [dir] : [])], { encoding: "utf8" });

test("ui_sources_have_no_html_sinks", () => {
  const r = run();
  assert.equal(r.status, 0, r.stderr);
});

test("check_sinks_catches_each_sink", () => {
  const sinks = [
    "el.innerHTML = x;", "el.outerHTML = x;", "el.insertAdjacentHTML('beforeend', x);", "document.write(x);",
    "eval(x);", "new Function(x)();", 'el.setAttribute("onclick", x);', "el.setAttribute('onerror', x);",
    "range.createContextualFragment(x);", "new DOMParser().parseFromString(x, 'text/html');",
    "el.setHTMLUnsafe(x);", "Document.parseHTMLUnsafe(x);", "img.setAttribute(`onload`, x);",
  ];
  for (const s of sinks) {
    const dir = mkdtempSync(join(tmpdir(), "sinks-"));
    writeFileSync(join(dir, "a.ts"), `export function f(el: any, x: string) { ${s} }\n`);
    const r = run(dir);
    assert.equal(r.status, 1, `not caught: ${s}`);
  }
});
