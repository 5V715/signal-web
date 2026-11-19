#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# CI step `image_has_no_vault_key`: fail if the vault deploy key (secret
# VAULT_DEPLOY_KEY, passed in the environment) or any OpenSSH private key
# appears in an image's layers (`docker history --no-trunc`), its filesystem,
# or the given files/directories (vendor/, build logs).
# Usage: VAULT_DEPLOY_KEY=... scripts/check-no-vault-key.sh [--image NAME] [PATH...]
# Never prints key material: only what was scanned and whether it matched.
set -euo pipefail

image=
if [ "${1:-}" = --image ]; then
  image=$2
  shift 2
fi
: "${VAULT_DEPLOY_KEY:?VAULT_DEPLOY_KEY must be set}"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
targets=()
if [ -n "$image" ]; then
  docker history --no-trunc "$image" > "$tmp/history.txt"
  mkdir "$tmp/fs"
  cid=$(docker create "$image")
  docker export "$cid" | tar -x -C "$tmp/fs"
  docker rm "$cid" > /dev/null
  targets+=("image history|$tmp/history.txt" "image filesystem|$tmp/fs")
fi
for p in "$@"; do targets+=("$p|$p"); done

# Every line of the key with at least 16 characters (the base64 body and the
# BEGIN/END lines; a shorter tail line carries next to no key material and
# would match by chance in a 100 MB tree).
key_lines() {
  printf '%s\n' "$VAULT_DEPLOY_KEY" | tr -d '\r' \
    | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | grep -E '^.{16,}$'
}
if [ "$(key_lines | wc -l)" -lt 3 ]; then
  echo "::error::VAULT_DEPLOY_KEY looks empty or truncated"
  exit 1
fi

found=0
check() { # $1: what, rest: grep arguments
  local what=$1 rc=0
  shift
  grep -qaF "$@" || rc=$?
  case $rc in
    0) echo "::error::vault key material found in $what"; found=1 ;;
    1) echo "ok: $what" ;;
    *) echo "::error::cannot scan $what"; found=1 ;;
  esac
}
for t in "${targets[@]}"; do
  what=${t%%|*} path=${t#*|}
  check "$what (private key marker)" -r -e 'BEGIN OPENSSH PRIVATE KEY' "$path"
  check "$what (deploy key lines)" -r -f <(key_lines) "$path"
done
exit "$found"
