#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# A release image tag is written once (the image is a rebuild, not reproducible).
#   scripts/check-image-tag-free.sh <owner> <package> <tag>
# Exit 0: the tag is free, or the package does not exist yet (the first release
# creates it). Exit 1: the tag exists, or the answer is unclear (fail closed).
# Asks the GitHub packages API (needs GH_TOKEN with packages:read), not the
# registry: ghcr answers a package that does not exist yet with "denied" and
# not "not found", which cannot be told apart from a real access problem.
set -uo pipefail
owner=${1:?owner} pkg=${2:?package} tag=${3:?tag}

type=$(gh api "users/$owner" --jq .type 2> /dev/null) || { echo "could not tell the type of owner $owner" >&2; exit 1; }
case $type in
  Organization) base=orgs ;;
  User) base=users ;;
  *) echo "could not tell the type of owner $owner ($type)" >&2; exit 1 ;;
esac

if out=$(gh api --paginate "$base/$owner/packages/container/$pkg/versions" --jq '.[].metadata.container.tags[]' 2>&1); then
  if grep -qxF -- "$tag" <<< "$out"; then
    echo "ghcr.io/$owner/$pkg:$tag already exists; refusing to overwrite it. To rebuild on purpose, delete that tag in the package settings first." >&2
    exit 1
  fi
  echo "ghcr.io/$owner/$pkg:$tag does not exist yet"
elif grep -q 'HTTP 404' <<< "$out"; then
  echo "package ghcr.io/$owner/$pkg does not exist yet: this is the first push"
else
  echo "could not tell whether ghcr.io/$owner/$pkg:$tag exists: $out" >&2
  exit 1
fi
