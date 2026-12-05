#!/usr/bin/env bash
# Runs every Go fuzz target in the module for the given time each.
# Usage: scripts/fuzz.sh 20s
#        scripts/fuzz.sh --list   prints the targets as a JSON list of
#                                 {"pkg": "./dir", "name": "FuzzX"} (for CI)
# Works with bash 3.2 (macOS) and later.
set -euo pipefail
cd "$(dirname "$0")/.."
T="${1:-20s}"
n=0
files=$(grep -rlE '^func Fuzz[A-Za-z0-9_]+\(' --include='*_test.go' . | grep -v '^./bin/' | sort || true)
if [[ "$T" == "--list" ]]; then
  sep=""
  printf '['
  for f in $files; do
    dir="./$(dirname "${f#./}")"
    for name in $(grep -oE '^func Fuzz[A-Za-z0-9_]+\(' "$f" | sed -E 's/^func (Fuzz[A-Za-z0-9_]+)\(/\1/'); do
      printf '%s{"pkg":"%s","name":"%s"}' "$sep" "$dir" "$name"
      sep=","
    done
  done
  printf ']\n'
  exit 0
fi
for f in $files; do
  dir="./$(dirname "${f#./}")"
  for name in $(grep -oE '^func Fuzz[A-Za-z0-9_]+\(' "$f" | sed -E 's/^func (Fuzz[A-Za-z0-9_]+)\(/\1/'); do
    echo "== fuzz $dir $name for $T"
    CGO_ENABLED=1 go test -run='^$' -fuzz="^${name}\$" -fuzztime="$T" "$dir"
    n=$((n + 1))
  done
done
echo "fuzz: ran $n target(s) for $T each"
