#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Print the manifest version for a release tag:
#   vN     -> N
#   vX.Y.Z -> X*1000000 + Y*1000 + Z   (Y, Z < 1000)
# Exit 1 for anything else. Used by .github/workflows/release.yml.
set -euo pipefail
tag=${1:?usage: scripts/tag-version.sh <tag>}
if [[ $tag =~ ^v(0|[1-9][0-9]{0,8})$ ]]; then
  echo "${BASH_REMATCH[1]}"
elif [[ $tag =~ ^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]]; then
  echo $(( BASH_REMATCH[1] * 1000000 + BASH_REMATCH[2] * 1000 + BASH_REMATCH[3] ))
else
  echo "tag-version: '$tag' is not vN or vX.Y.Z" >&2
  exit 1
fi
