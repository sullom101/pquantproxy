#!/usr/bin/env bash
# helm lint + helm template for every CI value set + kubeconform -strict.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ! -d charts/pqproxy ]]; then
  echo "helm-lint: no Helm chart in this tree yet (it arrives in Phase 10)"
  exit 0
fi
echo "helm-lint: chart found but this script was not updated in Phase 10" >&2
exit 1
