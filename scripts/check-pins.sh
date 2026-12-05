#!/usr/bin/env bash
# Fails if a GitHub Actions `uses:` line is not pinned to a full commit SHA
# with a version comment, e.g.
#   uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
# Local actions (./path) are allowed.
set -euo pipefail
cd "$(dirname "$0")/.."
bad=$(grep -rnE '^\s*(-\s+)?uses:' .github/workflows | grep -vE 'uses:\s+\./' | grep -vE '@[0-9a-f]{40} # v[0-9]' || true)
if [[ -n "$bad" ]]; then
  echo "These actions are not pinned to a commit SHA with a '# vX.Y.Z' comment:" >&2
  echo "$bad" >&2
  exit 1
fi
echo "check-pins: every action is pinned by commit SHA"
