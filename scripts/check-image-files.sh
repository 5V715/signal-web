#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# CI step image_has_only_the_bundle: the image holds the relay and exactly the
# files of the signed bundle (dist/), and nothing else; in particular no key
# file and no source. Usage: scripts/check-image-files.sh <image> <dist-dir>
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: $0 <image> <dist-dir>" >&2; exit 2; }
image=$1
dist=$2

c=$(docker create "$image")
trap 'docker rm -f "$c" > /dev/null' EXIT

# `docker create` adds the runtime's own mount points and files to the export.
got=$(docker export "$c" | tar -t \
  | grep -v '/$' \
  | grep -vxE '\.dockerenv|dev/console|etc/hostname|etc/hosts|etc/mtab|etc/resolv\.conf' \
  | sort)
want=$({ echo relay; (cd "$dist" && find . -type f | sed 's#^\./#srv/signal-web/#'); } | sort)

if [ "$got" != "$want" ]; then
  echo "::error::the image's files differ from relay + dist/ (< image, > expected)"
  diff <(echo "$got") <(echo "$want") || true
  exit 1
fi
if echo "$got" | grep -qE '\.key$|\.pem$|\.env$|\.git'; then
  echo "::error::a key-like or git file is in the image"
  exit 1
fi
echo "image holds $(echo "$got" | grep -c .) files: relay and the bundle, nothing else"
