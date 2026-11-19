// SPDX-License-Identifier: AGPL-3.0-only
// scripts/check-no-vault-key.sh (CI step image_has_no_vault_key): matches only
// what is specific to the deploy key, never format constants shared by every
// key of the same type, and reports paths, never content.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const ROOT = new URL("../../", import.meta.url).pathname;
const SCRIPT = join(ROOT, "scripts", "check-no-vault-key.sh");
const haveTools = ["ssh-keygen", "openssl"].every((t) => spawnSync(t, ["-h"]).error === undefined);
const skip = haveTools ? false : "needs ssh-keygen and openssl";

function sshKey(dir, name, type = "ed25519") {
  const f = join(dir, name);
  const r = spawnSync("ssh-keygen", ["-q", "-t", type, "-N", "", "-C", "", "-f", f]);
  assert.equal(r.status, 0, String(r.stderr));
  return readFileSync(f, "utf8");
}

/** A deploy key and a fake tree: vendor/ with unrelated fixture keys, a log. */
function setup() {
  const dir = mkdtempSync(join(tmpdir(), "no-vault-key-"));
  const secret = sshKey(dir, "deploy");
  const crate = join(dir, "vendor", "some-crate", "tests");
  mkdirSync(crate, { recursive: true });
  // Same type as the deploy key: identical armor and first base64 line.
  writeFileSync(join(crate, "fixture_ed25519"), sshKey(dir, "fixture"));
  const pkcs8 = spawnSync("openssl", ["genpkey", "-algorithm", "ed25519"], { encoding: "utf8" });
  assert.equal(pkcs8.status, 0, pkcs8.stderr);
  writeFileSync(join(crate, "pkcs8.pem"), pkcs8.stdout);
  mkdirSync(join(dir, "logs"));
  writeFileSync(join(dir, "logs", "build.log"), "step 1\nstep 2\n");
  return { dir, secret };
}

function check(dir, secret, args) {
  return spawnSync("bash", [SCRIPT, ...args], {
    cwd: dir,
    encoding: "utf8",
    env: { ...process.env, VAULT_DEPLOY_KEY: secret },
  });
}

test("check_no_vault_key_ignores_format_constant_lines", { skip }, () => {
  const { dir, secret } = setup();
  const r = check(dir, secret, ["--vendor", "vendor", "logs/build.log"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /ok: vendor/);
  assert.match(r.stdout, /ok: logs\/build\.log/);
});

test("check_no_vault_key_detects_real_key_line", { skip }, () => {
  const { dir, secret } = setup();
  // The second base64 line carries the public key: specific to this key.
  const line = secret.trim().split("\n")[2];
  const leak = join(dir, "vendor", "some-crate", "src");
  mkdirSync(leak, { recursive: true });
  writeFileSync(join(leak, "lib.rs"), `// ${line}\n`);
  const r = check(dir, secret, ["--vendor", "vendor", "logs/build.log"]);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /vendor\/some-crate\/src\/lib\.rs/);
  assert.doesNotMatch(r.stdout + r.stderr, /fixture_ed25519|pkcs8\.pem/);
  for (const l of secret.trim().split("\n").slice(1, -1)) {
    assert.ok(!(r.stdout + r.stderr).includes(l), "key material printed");
  }
});

test("check_no_vault_key_markers_outside_vendor", { skip }, () => {
  const { dir, secret } = setup();
  writeFileSync(join(dir, "logs", "build.log"), "-----BEGIN PRIVATE KEY-----\n");
  const r = check(dir, secret, ["--vendor", "vendor", "logs/build.log"]);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stdout, /logs\/build\.log/);
  assert.match(r.stdout, /ok: vendor/);
});

test("check_no_vault_key_refuses_unusable_secret", { skip }, () => {
  const { dir } = setup();
  const r = check(dir, "-----BEGIN OPENSSH PRIVATE KEY-----\n-----END OPENSSH PRIVATE KEY-----\n", ["logs/build.log"]);
  assert.notEqual(r.status, 0);
  assert.match(r.stdout + r.stderr, /VAULT_DEPLOY_KEY/);
});
