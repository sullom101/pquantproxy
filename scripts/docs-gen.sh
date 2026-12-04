#!/usr/bin/env bash
# Regenerates reference docs from code: config fields and metrics (Phase 1);
# CLI help and chart values arrive in Phases 10 and 13.
# With --check, fails if a generated page is out of date instead of writing.
set -euo pipefail
cd "$(dirname "$0")/.."
args=()
if [ "${1:-}" = "--check" ]; then args=(-check); fi
go run ./internal/config/gen-docs "${args[@]+"${args[@]}"}"
go run ./internal/metrics/gen-docs "${args[@]+"${args[@]}"}"
