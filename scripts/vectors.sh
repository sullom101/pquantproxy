#!/usr/bin/env bash
# Runs the known-answer vector tests (NIST ACVP, Wycheproof, pquantproxy wire format).
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ! -d test/vectors ]]; then
  echo "vectors: no vector tests in this tree yet (they arrive in Phase 2, task 2.6)"
  exit 0
fi
CGO_ENABLED=1 go test -count=1 -v -run 'Vectors' ./test/vectors/... | grep -E '^(=== RUN|--- |ok|FAIL|PASS|SKIP|\s+vectors_test)|skipped' || true
CGO_ENABLED=1 go test -count=1 -run 'Vectors' ./test/vectors/...
