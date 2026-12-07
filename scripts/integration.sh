#!/usr/bin/env bash
# Runs the integration tests against a real Keycloak, Vault,
# Envoy, NGINX and Traefik in Docker. Always tears the stack down, even
# when a test fails or you press Ctrl-C.
#
#   make integration                 # everything
#   IT_RUN=TestSAML make integration # only tests matching a pattern
#   IT_KEEP=1 make integration       # leave the stack up to look around
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(pwd)
dir=deploy/compose/integration
run="$dir/.run"
compose=(docker compose -p pquantproxy-it -f "$dir/compose.yaml" --env-file "$dir/test-credentials.env")

if ! docker info >/dev/null 2>&1; then
  echo "integration: Docker is not running. Start Docker and try again." >&2
  exit 1
fi

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "integration: failed; last log lines of each service:" >&2
    "${compose[@]}" logs --no-color --tail 40 >&2 || true
    if [ -n "${KEEP_LOGS:-}" ]; then
      mkdir -p "$KEEP_LOGS"
      "${compose[@]}" logs --no-color --timestamps >"$KEEP_LOGS/compose.log" 2>&1 || true
      echo "integration: full logs saved in $KEEP_LOGS/compose.log" >&2
    fi
  fi
  if [ "${IT_KEEP:-}" = "1" ]; then
    echo "integration: IT_KEEP=1, leaving the stack up. Remove it with: ${compose[*]} down -v" >&2
  else
    "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  exit "$status"
}
trap cleanup EXIT INT TERM

echo "integration: making keys, roots and certificates"
mkdir -p "$run/bin"
go build -o "$run/bin/" ./cmd/pquantproxy ./test/integration/itsetup
"$run/bin/itsetup" gen -src "$dir" -out "$run/files"

echo "integration: building the test image"
"${compose[@]}" build --quiet setup

echo "integration: starting Vault and storing the edge-vault signing seed"
"${compose[@]}" up -d --wait vault
VAULT_TOKEN=$(sed -n 's/^VAULT_DEV_ROOT_TOKEN=//p' "$dir/test-credentials.env")
# Vault can report healthy a moment before its published port accepts
# connections ("connection reset by peer"), so retry for a few seconds.
for try in 1 2 3 4 5 6 7 8 9 10; do
  if VAULT_ADDR=http://127.0.0.1:18200 VAULT_TOKEN="$VAULT_TOKEN" \
    "$run/bin/pquantproxy" keys generate -vault-kv secret/pquantproxy/edge-vault; then
    break
  fi
  [ "$try" = 10 ] && { echo "integration: could not write the signing seed to Vault" >&2; exit 1; }
  sleep 1
done

echo "integration: starting the rest of the stack"
"${compose[@]}" up -d --wait --wait-timeout 300 keycloak
"${compose[@]}" up -d

echo "integration: running the tests"
IT_ROOT="$root" IT_PQUANTPROXY="$root/$run/bin/pquantproxy" \
  go test -tags integration -count=1 -timeout 20m -run "${IT_RUN:-.}" -v ./test/integration/
