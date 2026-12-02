// SPDX-License-Identifier: AGPL-3.0-only
// scripts/check-image-tag-free.sh: the first release works when the ghcr package does
// not exist yet; an existing release tag is never overwritten; anything unclear fails closed.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, chmodSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const SCRIPT = new URL("../check-image-tag-free.sh", import.meta.url).pathname;

function run(ghBody) {
  const dir = mkdtempSync(join(tmpdir(), "tag-free-"));
  mkdirSync(join(dir, "bin"));
  writeFileSync(join(dir, "bin", "gh"), `#!/usr/bin/env bash\n${ghBody}\n`);
  chmodSync(join(dir, "bin", "gh"), 0o755);
  return spawnSync("bash", [SCRIPT, "5v715", "signal-web", "v1"], {
    encoding: "utf8", env: { ...process.env, PATH: `${join(dir, "bin")}:${process.env.PATH}` },
  });
}
// `gh api users/<owner>` answers the owner type; the versions call is what each test varies.
const gh = (versions) => `
case "$2" in
  users/5v715) echo User ;;
  *) ${versions} ;;
esac`;

test("package_does_not_exist_yet_first_release_proceeds", () => {
  const r = run(gh('echo "gh: Not Found (HTTP 404)" >&2; exit 1'));
  assert.equal(r.status, 0, r.stderr + r.stdout);
  assert.match(r.stdout, /does not exist yet/);
});

test("package_exists_without_this_tag_proceeds", () => {
  const r = run(gh('printf "sha-abc\\nmain\\nv0\\n"'));
  assert.equal(r.status, 0, r.stderr + r.stdout);
});

test("existing_release_tag_is_refused", () => {
  const r = run(gh('printf "sha-abc\\nv1\\nlatest\\n"'));
  assert.notEqual(r.status, 0);
  assert.match(r.stderr + r.stdout, /already exists/);
});

test("a_tag_that_only_contains_the_name_is_not_a_match", () => {
  assert.equal(run(gh('printf "v1.2.3\\nv10\\nxv1\\n"')).status, 0);
});

test("unclear_answers_fail_closed", () => {
  for (const body of ['echo "gh: Forbidden (HTTP 403)" >&2; exit 1', 'echo "gh: Bad gateway (HTTP 502)" >&2; exit 1', "exit 1"]) {
    const r = run(gh(body));
    assert.notEqual(r.status, 0, body);
    assert.match(r.stderr + r.stdout, /could not tell/);
  }
});

test("an_unknown_owner_type_fails_closed", () => {
  const r = run(`echo "gh: Not Found (HTTP 404)" >&2; exit 1`);
  assert.notEqual(r.status, 0);
});
