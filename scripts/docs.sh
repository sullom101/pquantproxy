#!/usr/bin/env bash
# Builds (or serves) the Hugo docs site and checks every internal link with
# htmltest. Hugo and htmltest come from ./bin (make tools); the Hextra theme
# is a Hugo module pinned in site/go.mod. No Node needed.
# Usage: scripts/docs.sh build|serve
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PWD/bin:$PATH"
for t in hugo htmltest; do
  command -v "$t" >/dev/null || { echo "docs: $t is missing. Run: make tools" >&2; exit 1; }
done
case "${1:-build}" in
  serve)
    exec hugo server --source site
    ;;
  build)
    rm -rf site/public
    hugo --source site --minify --panicOnWarning --printPathWarnings
    htmltest -c site/htmltest.yml
    echo "docs: site built in site/public with no broken links"
    ;;
  *)
    echo "usage: scripts/docs.sh build|serve" >&2
    exit 2
    ;;
esac
