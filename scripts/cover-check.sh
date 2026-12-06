#!/usr/bin/env bash
# Measures test coverage and enforces the thresholds from PLAN.md section 2.5:
#   >= 85% for the security-critical packages listed below (when they exist),
#   >= 70% overall for product code (demo programs and test helpers excluded).
set -euo pipefail
cd "$(dirname "$0")/.."
STRICT=(countersign jose keyset policy native authz/extauthz authz/forward decision)
EXCLUDE_RE='/cmd/demo-|/cmd/pqclient|/internal/demo|/test/|/tools/|/vaulttest$|/kmstest$'
mod=$(go list -m)
pkgs=$(go list ./... | grep -vE "$EXCLUDE_RE")
# TestLatencyBudget is left out here because coverage instrumentation slows
# the guard down (p99 4.1 ms against the 2 ms budget on a CI runner). It runs
# on its own, uninstrumented, in `make latency`.
CGO_ENABLED=1 go test -count=1 -timeout "${TESTTIMEOUT:-30m}" -skip '^TestLatencyBudget$' -coverprofile=coverage.out $pkgs >/tmp/pquantproxy-cover.$$ 2>&1 || { cat /tmp/pquantproxy-cover.$$; exit 1; }
fail=0
echo "Package coverage:"
while read -r line; do
  pkg=$(awk '{print $2}' <<<"$line"); pct=$(grep -oE '[0-9.]+% of statements' <<<"$line" | grep -oE '^[0-9.]+' || echo 0)
  short=${pkg#"$mod"/}; short=${short#internal/}
  need=0
  for s in "${STRICT[@]}"; do [[ "$short" == "$s" ]] && need=85; done
  mark=""
  if (( need > 0 )) && awk -v p="$pct" -v n="$need" 'BEGIN{exit !(p<n)}'; then mark="  <- below $need%"; fail=1; fi
  printf "  %-40s %6s%%%s\n" "$short" "$pct" "$mark"
done < <(grep -E '^ok ' /tmp/pquantproxy-cover.$$)
rm -f /tmp/pquantproxy-cover.$$
total=$(go tool cover -func=coverage.out | awk '/^total:/{gsub("%","",$3);print $3}')
echo "Overall product code: ${total}% (need 70%)"
awk -v p="$total" 'BEGIN{exit !(p<70)}' && { echo "Overall coverage is below 70%. Add tests for the packages listed above."; fail=1; }
exit $fail
