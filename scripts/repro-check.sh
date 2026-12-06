#!/usr/bin/env bash
# Builds the linux/amd64 pquantproxy binary twice, each in its own fresh copy of
# the current commit with its own empty module cache, and fails unless the
# two binaries are byte-for-byte identical.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT
commit=$(git rev-parse HEAD)
for i in 1 2; do
  git worktree add -q --detach "$work/src$i" "$commit"
  (
    cd "$work/src$i"
    GOMODCACHE="$work/mod$i" GOCACHE="$work/cache$i" GOFLAGS=-mod=mod \
      CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
      go build -trimpath -buildvcs=true -ldflags "-s -w -buildid=" -o "$work/pquantproxy-$i" ./cmd/pquantproxy
  )
  git worktree remove --force "$work/src$i"
done
h1=$(shasum -a 256 "$work/pquantproxy-1" | awk '{print $1}')
h2=$(shasum -a 256 "$work/pquantproxy-2" | awk '{print $1}')
echo "build 1: $h1"
echo "build 2: $h2"
if [[ "$h1" != "$h2" ]]; then
  echo "The two builds differ, so the build is not reproducible. Compare them with: go version -m <binary>" >&2
  exit 1
fi
echo "repro-check: both builds are identical"
