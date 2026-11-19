#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# CI steps `image_has_no_vault_key` / `vendor_has_no_vault_key`: fail if the
# vault deploy key (secret VAULT_DEPLOY_KEY, passed in the environment) leaked
# into an image or a tree.
#
# Usage: VAULT_DEPLOY_KEY=... scripts/check-no-vault-key.sh \
#          [--image NAME] [--vendor DIR]... [PATH...]
#
# - The key's own lines: every line of VAULT_DEPLOY_KEY except the armor
#   (-----BEGIN/END ...-----) and except lines that a freshly generated
#   throwaway key of the same type has too (format constants such as the
#   OpenSSH "openssh-key-v1, none, none" header line). Searched everywhere.
# - Private key markers (BEGIN OPENSSH PRIVATE KEY, BEGIN PRIVATE KEY):
#   searched in the image (`docker history --no-trunc` and its filesystem) and
#   in PATHs (logs, build context), not in --vendor DIRs, where crates
#   legitimately ship fixture keys.
# On a match only the matching file paths are printed, never their content.
set -euo pipefail

image=
vendor=()
paths=()
while [ $# -gt 0 ]; do
  case $1 in
    --image) image=$2; shift 2 ;;
    --vendor) vendor+=("$2"); shift 2 ;;
    *) paths+=("$1"); shift ;;
  esac
done
if [ -z "${VAULT_DEPLOY_KEY:-}" ]; then
  echo "::error::VAULT_DEPLOY_KEY must be set"
  exit 2
fi

tmp=$(mktemp -d)
chmod 0700 "$tmp"
trap 'rm -rf "$tmp"' EXIT

norm() { tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | grep -v -e '^$' -e '^-----' || true; }

# A throwaway key of the same format and type (never stored anywhere else).
throwaway() {
  local first body type
  first=$(printf '%s\n' "$VAULT_DEPLOY_KEY" | norm_armor | head -n 1)
  case $first in
    '-----BEGIN OPENSSH PRIVATE KEY-----')
      body=$(printf '%s\n' "$VAULT_DEPLOY_KEY" | norm | tr -d '\n')
      type=$(printf '%s' "$body" | base64 -d 2> /dev/null | grep -aoE 'ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)' | head -n 1 || true)
      case $type in
        ssh-ed25519) set -- -t ed25519 ;;
        ssh-rsa) set -- -t rsa -b 4096 ;;
        ecdsa-sha2-nistp256) set -- -t ecdsa -b 256 ;;
        ecdsa-sha2-nistp384) set -- -t ecdsa -b 384 ;;
        ecdsa-sha2-nistp521) set -- -t ecdsa -b 521 ;;
        *) set -- -t ed25519 ;;
      esac
      ssh-keygen -q "$@" -N '' -C '' -f "$tmp/throwaway" > /dev/null
      cat "$tmp/throwaway"
      ;;
    '-----BEGIN PRIVATE KEY-----')
      openssl genpkey -algorithm ed25519 2> /dev/null || true
      ;;
  esac
}
norm_armor() { tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | grep -v '^$' || true; }

constant=$(throwaway | norm)
key_lines=$(printf '%s\n' "$VAULT_DEPLOY_KEY" | norm | grep -vxF -f <(printf '%s\n' "$constant") || true)
if [ "$(printf '%s' "$key_lines" | grep -c '' || true)" -lt 1 ]; then
  echo "::error::VAULT_DEPLOY_KEY has no key-specific lines (empty, truncated or not a private key)"
  exit 2
fi

found=0
# $1: label, $2: path prefix to strip from reported paths, $3: path, rest: grep pattern args
scan() {
  local what=$1 strip=$2 path=$3 rc=0 hits
  shift 3
  hits=$(grep -rlaF "$@" -- "$path" 2> "$tmp/err") || rc=$?
  case $rc in
    0)
      echo "::error::vault key material found in $what:"
      printf '%s\n' "$hits" | sed -e "s#^$strip##" -e 's/^/  /'
      found=1
      ;;
    1) echo "ok: $what" ;;
    *) echo "::error::cannot scan $what ($(head -c 200 "$tmp/err"))"; found=1 ;;
  esac
}
markers=(-e 'BEGIN OPENSSH PRIVATE KEY' -e 'BEGIN PRIVATE KEY')

if [ -n "$image" ]; then
  docker history --no-trunc "$image" > "$tmp/history.txt"
  mkdir "$tmp/fs"
  cid=$(docker create "$image")
  docker export "$cid" | tar -x -C "$tmp/fs"
  docker rm "$cid" > /dev/null
  scan "image history (deploy key lines)" "$tmp/" "$tmp/history.txt" -f <(printf '%s\n' "$key_lines")
  scan "image history (private key marker)" "$tmp/" "$tmp/history.txt" "${markers[@]}"
  scan "image filesystem (deploy key lines)" "$tmp/fs" "$tmp/fs" -f <(printf '%s\n' "$key_lines")
  scan "image filesystem (private key marker)" "$tmp/fs" "$tmp/fs" "${markers[@]}"
fi
for p in "${vendor[@]}"; do
  scan "$p (deploy key lines)" "" "$p" -f <(printf '%s\n' "$key_lines")
done
for p in "${paths[@]}"; do
  scan "$p (deploy key lines)" "" "$p" -f <(printf '%s\n' "$key_lines")
  scan "$p (private key marker)" "" "$p" "${markers[@]}"
done
exit "$found"
