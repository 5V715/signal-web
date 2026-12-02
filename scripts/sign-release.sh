#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Owner, offline: sign the release bundle CI built for a tag.
#
#   scripts/sign-release.sh [--push] [--bundle FILE --trusted-root FILE] <tag> </path/to/release.key>
#
# Run it from your own clone, which holds your tag. Before it signs anything it:
#  - takes the commit from YOUR LOCAL tag (a signed tag must pass `git tag -v`;
#    for an unsigned tag it says that only your clone vouches for the commit);
#  - requires the remote tag to name the same commit (a moved tag is refused);
#  - requires branch release-dist/<tag> to equal that commit outside dist/;
#  - verifies the attestation of dist/manifest.json, independently of the branch,
#    bound to that commit and to the exact workflow identity (gh attestation
#    verify --cert-identity ...release.yml@refs/tags/<tag> --source-digest <commit>;
#    --signer-workflow would also accept a look-alike such as release.yml.yml);
#  - requires channel "release" and the version the tag stands for, and shows
#    the signer fingerprint, so a CI-channel (throwaway key) bundle never gets
#    an owner signature (`signer sign` also refuses a key other than the one
#    the manifest names).
# It then signs, verifies against keys/release.pub of the tagged commit, and
# commits dist/manifest.sig on top of the branch in a temporary worktree. With
# --push it pushes that commit (no force); without, it prints the command.
# Environment: SIGNAL_WEB_REPO (default 5V715/signal-web), SIGNER (default
# `cargo run --quiet --locked -p signer --`, run from the repository root).
set -euo pipefail

die() { echo "sign-release: $*" >&2; exit 1; }

push=0 bundle="" trusted_root=""
while [ $# -gt 0 ]; do
  case $1 in
    --push) push=1; shift ;;
    --bundle) bundle=${2:?--bundle needs a file}; shift 2 ;;
    --trusted-root) trusted_root=${2:?--trusted-root needs a file}; shift 2 ;;
    --) shift; break ;;
    -*) die "unknown option $1" ;;
    *) break ;;
  esac
done
[ $# -eq 2 ] || die "usage: scripts/sign-release.sh [--push] [--bundle F --trusted-root F] <tag> <release.key>"
tag=$1
key=$2
[ -f "$key" ] || die "no such key file: $key"

REPO=${SIGNAL_WEB_REPO:-5V715/signal-web}
SIGNER=${SIGNER:-"cargo run --quiet --locked -p signer --"}
root=$(git rev-parse --show-toplevel)
version=$("$root/scripts/tag-version.sh" "$tag") || die "bad tag $tag"
[ "$version" != 0 ] || die "version 0 is the CI channel's; an owner release needs version >= 1"

# 1. The commit you reviewed: your local tag.
commit=$(git -C "$root" rev-parse --verify --quiet "refs/tags/$tag^{commit}") ||
  die "no local tag $tag in $root: fetch or create it (git fetch origin tag $tag), check it is the commit you reviewed, then run this again"
if [ "$(git -C "$root" cat-file -t "refs/tags/$tag")" = tag ] &&
  git -C "$root" cat-file -p "refs/tags/$tag" | grep -q -- '-----BEGIN '; then
  log=$(git -C "$root" tag -v "$tag" 2>&1) || {
    printf '%s\n' "$log" >&2
    die "tag $tag is signed but its signature does not verify (git tag -v; configure the key, e.g. gpg.ssh.allowedSignersFile); nothing was signed"
  }
  echo "tag signature: verified (git tag -v $tag); commit $commit"
else
  echo "note: tag $tag is not signed: only this clone's tag vouches for commit $commit; check it is the commit you reviewed (git log -1 $commit)"
fi

# 2. The remote tag must name the same commit.
remote=$(gh api "repos/$REPO/git/ref/tags/$tag" --jq '.object.type + " " + .object.sha') ||
  die "could not read the remote tag $tag"
for _ in 1 2 3; do
  case "$remote" in
    "tag "*) remote=$(gh api "repos/$REPO/git/tags/${remote#tag }" --jq '.object.type + " " + .object.sha') ||
      die "could not read the remote tag object of $tag" ;;
    *) break ;;
  esac
done
[ "$remote" = "commit $commit" ] ||
  die "the remote tag $tag names '${remote#commit }', but your local tag names $commit (moved?); nothing was signed"

# 3. The release-dist branch: the tagged tree plus dist/, not yet signed.
git -C "$root" fetch -q origin "refs/heads/release-dist/$tag:refs/remotes/origin/release-dist/$tag" ||
  die "could not fetch branch release-dist/$tag (did the release workflow's dist job run?)"
branch=$(git -C "$root" rev-parse --verify "refs/remotes/origin/release-dist/$tag^{commit}")
git -C "$root" diff --quiet "$commit" "$branch" -- . ':(exclude)dist' ||
  die "release-dist/$tag differs from tag $tag outside dist/; refusing"
if git -C "$root" cat-file -e "$branch:dist/manifest.sig" 2> /dev/null; then
  die "release-dist/$tag is already signed (dist/manifest.sig exists); refusing"
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sign-release.XXXXXX")
trap 'git -C "$root" worktree remove --force "$tmp/wt" > /dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
git -C "$root" archive "$branch" dist | tar -x -C "$tmp"
git -C "$root" show "$commit:keys/release.pub" > "$tmp/release.pub" ||
  die "keys/release.pub is not committed at $tag"

# 4. Where the manifest came from, independent of the branch.
att=(gh attestation verify "$tmp/dist/manifest.json" --repo "$REPO"
  --cert-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$tag"
  --source-ref "refs/tags/$tag" --source-digest "$commit" --deny-self-hosted-runners)
if [ -n "$bundle" ]; then att+=(--bundle "$bundle"); fi
if [ -n "$trusted_root" ]; then att+=(--custom-trusted-root "$trusted_root"); fi
if ! "${att[@]}" > "$tmp/attestation.log" 2>&1; then
  cat "$tmp/attestation.log" >&2
  die "dist/manifest.json has no valid attestation from release.yml at refs/tags/$tag, commit $commit; nothing was signed"
fi
echo "attestation: built by release.yml from refs/tags/$tag at commit $commit"

# 5. What it says it is.
field() { node -p "JSON.parse(require('fs').readFileSync(process.argv[1])).$1" "$tmp/dist/manifest.json"; }
[ "$(field channel)" = release ] || die "manifest channel is '$(field channel)', not release; refusing"
[ "$(field version)" = "$version" ] || die "manifest version $(field version) is not tag $tag's ($version); refusing"
echo "version $(field version), channel $(field channel), signer $(field signer)"
echo "manifest.json sha256: $(sha256sum "$tmp/dist/manifest.json" | cut -d' ' -f1)"
echo "files: $(node -p "Object.keys(JSON.parse(require('fs').readFileSync(process.argv[1])).files).length" "$tmp/dist/manifest.json")"

# 6. Sign, verify against the tagged public key, commit the signature.
cd "$root"
# shellcheck disable=SC2086 # SIGNER is a command line
$SIGNER sign "$tmp/dist" "$key" > /dev/null
# shellcheck disable=SC2086
[ "$($SIGNER verify "$tmp/dist" "$tmp/release.pub")" = OK ] || die "the signature does not verify against keys/release.pub at $tag"
git worktree add -q --detach "$tmp/wt" "$branch"
cp "$tmp/dist/manifest.sig" "$tmp/wt/dist/manifest.sig"
git -C "$tmp/wt" add -f dist/manifest.sig
git -C "$tmp/wt" commit -q -m "release $tag: signature"
signed=$(git -C "$tmp/wt" rev-parse HEAD)
if [ "$push" = 1 ]; then
  git -C "$tmp/wt" push origin "$signed:refs/heads/release-dist/$tag"
  echo "pushed $signed to release-dist/$tag"
else
  git -C "$root" update-ref "refs/signed/$tag" "$signed"
  echo "signed commit $signed (kept as refs/signed/$tag). Push it: git push origin $signed:refs/heads/release-dist/$tag"
fi
