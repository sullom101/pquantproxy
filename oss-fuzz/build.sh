#!/bin/bash -eu
# OSS-Fuzz build script: compiles every Go native fuzz target in pqproxy.
# Targets are found the same way scripts/fuzz.sh finds them, so a new
# Fuzz* function is picked up without editing this file.
cd "$SRC/pqproxy"
grep -rlE '^func Fuzz[A-Za-z0-9_]+\(' --include='*_test.go' internal pkg | sort | while read -r f; do
  pkg="github.com/sullom101/pqproxy/$(dirname "$f")"
  for name in $(grep -oE '^func Fuzz[A-Za-z0-9_]+\(' "$f" | sed -E 's/^func (Fuzz[A-Za-z0-9_]+)\(/\1/'); do
    compile_native_go_fuzzer "$pkg" "$name" "$name"
  done
done
