#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# CI step image_has_only_the_bundle: the image holds the relay and exactly the
# files of the signed bundle (dist/) with the precompressed .br/.gz siblings
# the image build adds, and nothing else; in particular no key file and no source. Usage: scripts/check-image-files.sh <image> <dist-dir>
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

# The image build adds precompressed siblings (<file>.br, <file>.gz) of bundle
# files; each must belong to a bundle file, and the core wasm must have both.
sibling_re='^srv/signal-web/.+\.(br|gz)$'
siblings=$(echo "$got" | grep -E "$sibling_re" || true)
got_plain=$(echo "$got" | grep -vE "$sibling_re" || true)
orphans=""
while IFS= read -r s; do
  [ -n "$s" ] || continue
  grep -qxF -- "${s%.*}" <<< "$want" || orphans+="$s"$'\n'
done <<< "$siblings"

if [ "$got_plain" != "$want" ] || [ -n "$orphans" ]; then
  echo "::error::the image's files differ from relay + dist/ and its .br/.gz siblings (< image, > expected)"
  diff <(echo "$got_plain") <(echo "$want") || true
  [ -z "$orphans" ] || printf '%s' "$orphans" | sed 's/^/sibling without its bundle file: /'
  exit 1
fi
for ext in br gz; do
  if ! grep -qxF "srv/signal-web/core/signal_web_core_bg.wasm.$ext" <<< "$siblings"; then
    echo "::error::the core wasm has no precompressed .$ext sibling in the image"
    exit 1
  fi
done
if echo "$got" | grep -qE '\.key$|\.pem$|\.env$|\.git'; then
  echo "::error::a key-like or git file is in the image"
  exit 1
fi
echo "image holds $(echo "$got" | grep -c .) files: relay, the bundle and $(echo "$siblings" | grep -c .) precompressed siblings, nothing else"
