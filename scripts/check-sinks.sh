#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Fail if HTML/script-injection sinks appear in the UI sources.
# Usage: scripts/check-sinks.sh [dir...]   (default: ui/src)
set -euo pipefail
cd "$(dirname "$0")/.."
dirs=("$@")
[ ${#dirs[@]} -eq 0 ] && dirs=(ui/src)
pattern='innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|setAttribute\(["'"'"'`]on|createContextualFragment|DOMParser|parseFromString|setHTMLUnsafe|parseHTMLUnsafe'
if hits=$(grep -rnE --include='*.ts' --include='*.mts' --include='*.js' --include='*.mjs' --include='*.html' "$pattern" "${dirs[@]}"); then
  echo "check-sinks: forbidden DOM/script sink(s) found:" >&2
  echo "$hits" >&2
  exit 1
fi
echo "check-sinks: OK (${dirs[*]})"
