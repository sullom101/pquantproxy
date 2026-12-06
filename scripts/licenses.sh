#!/usr/bin/env bash
# Writes THIRD_PARTY_LICENSES.md and fails on forbidden or restricted
# licenses (GPL, AGPL and similar), using go-licenses from ./bin.
# Usage: scripts/licenses.sh [--check]   (--check: fail if the file is stale)
set -euo pipefail
cd "$(dirname "$0")/.."
export GOOS=linux GOARCH=amd64 GOFLAGS=-mod=mod
gl=./bin/go-licenses
out=THIRD_PARTY_LICENSES.md
"$gl" check ./cmd/pquantproxy --disallowed_types=forbidden,restricted 2>/dev/null || {
  echo "licenses: a dependency uses a forbidden or restricted license (such as GPL or AGPL). Run: $gl check ./cmd/pquantproxy --disallowed_types=forbidden,restricted" >&2
  exit 1
}
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
"$gl" report ./cmd/pquantproxy --template scripts/licenses/report.md.tpl 2>/dev/null >"$tmp"
if [[ "${1:-}" == "--check" ]]; then
  if ! diff -u "$out" "$tmp"; then
    echo "licenses: $out is out of date. Run: make licenses" >&2
    exit 1
  fi
  echo "licenses: $out is current and every license is allowed"
  exit 0
fi
mv "$tmp" "$out"
trap - EXIT
echo "licenses: wrote $out"
