#!/usr/bin/env bash
# Builds (or serves) the Hugo docs site and checks links with htmltest.
# Usage: scripts/docs.sh build|serve
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ! -f site/hugo.yaml ]]; then
  echo "docs: no docs site in this tree yet (it arrives in Phase 13)"
  exit 0
fi
echo "docs: site found but this script was not updated in Phase 13" >&2
exit 1
