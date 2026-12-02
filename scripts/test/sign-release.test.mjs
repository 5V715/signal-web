// SPDX-License-Identifier: AGPL-3.0-only
// scripts/sign-release.sh against a temporary git remote, a fake `gh` and a fake signer:
// what it refuses before signing, and the exact attestation identity it asks for.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, chmodSync, cpSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const ROOT = new URL("../../", import.meta.url).pathname;
const SCRIPT = join(ROOT, "scripts", "sign-release.sh");
const REPO = "5V715/signal-web";

const sh = (cwd, cmd, args, env = {}) => {
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8", env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t", ...env } });
  if (r.status !== 0 && cmd === "git") throw new Error(`${cmd} ${args.join(" ")}: ${r.stderr}`);
  return r;
};
const git = (cwd, ...a) => sh(cwd, "git", ["-c", "user.name=t", "-c", "user.email=t@t", ...a]).stdout.trim();

// A remote with tag v3 (source commit) and release-dist/v3 (tagged tree + dist/).
function fixture({ channel = "release", version = 3, extraOnBranch = false, signed = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "sign-release-"));
  const remote = join(dir, "remote.git");
  const clone = join(dir, "clone");
  git(dir, "init", "-q", "--bare", "-b", "main", remote);
  git(dir, "clone", "-q", remote, clone);
  mkdirSync(join(clone, "scripts"));
  mkdirSync(join(clone, "keys"));
  cpSync(join(ROOT, "scripts", "tag-version.sh"), join(clone, "scripts", "tag-version.sh"));
  writeFileSync(join(clone, "keys", "release.pub"), "PUB\n");
  writeFileSync(join(clone, "src.txt"), "source\n");
  git(clone, "add", "-A");
  git(clone, "commit", "-q", "-m", "src");
  git(clone, "tag", "v3");
  const commit = git(clone, "rev-parse", "HEAD");
  git(clone, "push", "-q", "origin", "main", "v3");
  mkdirSync(join(clone, "dist"));
  writeFileSync(join(clone, "dist", "manifest.json"), JSON.stringify({ channel, version, signer: "sig-fp", files: { "a.js": "x" } }));
  if (extraOnBranch) writeFileSync(join(clone, "src.txt"), "tampered\n");
  if (signed) writeFileSync(join(clone, "dist", "manifest.sig"), "SIG");
  git(clone, "add", "-A", "-f");
  git(clone, "commit", "-q", "-m", "dist");
  git(clone, "push", "-q", "origin", "HEAD:refs/heads/release-dist/v3");
  git(clone, "reset", "-q", "--hard", commit);
  const bin = join(dir, "bin");
  mkdirSync(bin);
  const gh = join(bin, "gh");
  writeFileSync(gh, `#!/usr/bin/env bash
echo "$@" >> "$FAKE_GH_LOG"
case "$2" in
  repos/*/git/ref/tags/*) echo "$FAKE_REMOTE_TAG" ;;
  *) [ "$1 $2" = "attestation verify" ] && { [ "$FAKE_ATT" = ok ] && echo verified || { echo "no attestation" >&2; exit 1; }; } ;;
esac
`);
  chmodSync(gh, 0o755);
  const signer = join(dir, "signer");
  writeFileSync(signer, `#!/usr/bin/env bash
case "$1" in
  sign) echo SIGNATURE > "$2/manifest.sig" ;;
  verify) echo OK ;;
esac
`);
  chmodSync(signer, 0o755);
  writeFileSync(join(dir, "key"), "k");
  return { dir, clone, commit, env: { PATH: `${bin}:${process.env.PATH}`, SIGNER: signer, FAKE_GH_LOG: join(dir, "gh.log"), FAKE_ATT: "ok", FAKE_REMOTE_TAG: `commit ${commit}` } };
}
const run = (f, args = ["v3", join(f.dir, "key")], env = {}) => sh(f.clone, "bash", [SCRIPT, ...args], { ...f.env, ...env });

test("signs_after_verifying_with_exact_identity_and_source_digest", () => {
  const f = fixture();
  const r = run(f);
  assert.equal(r.status, 0, r.stderr + r.stdout);
  assert.match(r.stdout, /attestation: built by release.yml from refs\/tags\/v3/);
  assert.match(r.stdout, /not signed: only this clone's tag vouches/);
  const log = readFileSync(f.env.FAKE_GH_LOG, "utf8");
  assert.ok(log.includes(`--cert-identity https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/v3`), log);
  assert.ok(log.includes(`--source-digest ${f.commit}`), log);
  assert.ok(log.includes("--source-ref refs/tags/v3"), log);
  assert.ok(log.includes("--deny-self-hosted-runners"), log);
  assert.ok(!log.includes("--signer-workflow"), "prefix match would accept look-alike workflows");
  const signed = git(f.clone, "rev-parse", "refs/signed/v3");
  assert.equal(git(f.clone, "show", `${signed}:dist/manifest.sig`), "SIGNATURE");
});

test("push_flag_pushes_without_force", () => {
  const f = fixture();
  const r = run(f, ["--push", "v3", join(f.dir, "key")]);
  assert.equal(r.status, 0, r.stderr);
  assert.match(git(f.dir, "--git-dir", join(f.dir, "remote.git"), "show", "release-dist/v3:dist/manifest.sig"), /SIGNATURE/);
});

test("refuses_a_moved_remote_tag", () => {
  const f = fixture();
  const r = run(f, undefined, { FAKE_REMOTE_TAG: "commit " + "0".repeat(40) });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /remote tag v3 names/);
  assert.ok(!existsSync(join(f.clone, ".git", "refs", "signed")));
});

test("refuses_without_valid_attestation", () => {
  const f = fixture();
  const r = run(f, undefined, { FAKE_ATT: "bad" });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /no valid attestation/);
});

test("refuses_a_ci_channel_bundle", () => {
  const f = fixture({ channel: "ci-ephemeral", version: 0 });
  const r = run(f);
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /channel is 'ci-ephemeral'/);
});

test("refuses_a_version_that_is_not_the_tags", () => {
  const f = fixture({ version: 4 });
  const r = run(f);
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /version 4 is not tag v3's/);
});

test("refuses_a_branch_that_differs_outside_dist", () => {
  const f = fixture({ extraOnBranch: true });
  const r = run(f);
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /differs from tag v3 outside dist/);
});

test("refuses_an_already_signed_branch_and_a_missing_local_tag", () => {
  const f = fixture({ signed: true });
  assert.match(run(f).stderr, /already signed/);
  const g = fixture();
  git(g.clone, "tag", "-d", "v3");
  assert.match(run(g).stderr, /no local tag v3/);
});
