#!/usr/bin/env bash
# Runs the whole demo on this machine, no Docker needed:
#   a legacy identity provider (RSA only), an identity provider that already
#   signs ML-DSA tokens itself, and a legacy app;
#   a pquantproxy edge in front of the legacy IdP, a guard in front of the app,
#   and an egress proxy beside a SCIM provisioning client.
# One policy covers both IdPs, and the demo ends with the evidence report.
# Everything is set up with `pquantproxy init`, exactly as you would for real.
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=$(mktemp -d)
trap 'exec 2>/dev/null; kill $(jobs -p) || true; rm -rf "$WORK"' EXIT
step() { printf '\n== %s\n' "$*"; }
logs() { for f in "$WORK"/*.log; do echo "--- $(basename "$f")"; cat "$f"; done; }

go build -o "$WORK/bin/" ./cmd/...
B="$WORK/bin"

step "Systems that stay unchanged"
"$B/demo-idp" -listen 127.0.0.1:9000 -issuer https://localhost:8443 2>"$WORK/idp.log" &
"$B/demo-idp" -listen 127.0.0.1:9050 -issuer http://127.0.0.1:9050 -native-alg ML-DSA-65 2>"$WORK/native-idp.log" &
"$B/demo-api" -listen 127.0.0.1:9100 -idp http://127.0.0.1:9000 -native-idp http://127.0.0.1:9050 2>"$WORK/api.log" &
echo "legacy identity provider (RSA) on 127.0.0.1:9000"
echo "identity provider with native ML-DSA-65 tokens on 127.0.0.1:9050"
echo "app on 127.0.0.1:9100"

step "Set up the proxy in front of the legacy identity provider"
"$B/pquantproxy" init edge -dir "$WORK/idp" -idp-url http://127.0.0.1:9000 -idp-name idp \
  -listen 127.0.0.1:8443 -admin 127.0.0.1:9901

step "Set up the proxy beside the SCIM client (it will call the app's proxy)"
"$B/pquantproxy" init egress -dir "$WORK/scim" -target https://localhost:9443 -target-ca "$WORK/app/tls/cert.pem" \
  -name scim -listen 127.0.0.1:8480 -admin 127.0.0.1:9903

step "Set up the proxy in front of the app, trusting the edge and the SCIM proxy"
"$B/pquantproxy" init guard -dir "$WORK/app" -gateway none -app-url http://127.0.0.1:9100 \
  -trust "$WORK/idp/trust-bundle,$WORK/scim/trust-bundle" -listen 127.0.0.1:9443 -admin 127.0.0.1:9902

step "One policy for both identity providers"
# Register the native IdP next to the two from the trust bundles, tell the
# guard which issuer is the legacy IdP (so its unsigned logins are counted
# against it), move the route's mode into policy rules, and write decisions
# to a file for the report.
CFG="$WORK/app/pquantproxy.yaml"
awk '
  /^idps:/ { print; print "  - name: pq-idp"; print "    issuers: [\"http://127.0.0.1:9050\"]";
             print "    native: {audiences: [orders-api], cache_dir: native-cache}"; next }
  /^  - name: idp$/ { print; print "    issuers: [\"https://localhost:8443\"]";
                    print "    saml_entity_ids: [\"https://localhost:8443\"]"; next }
  /^    mode: monitor$/ { next }
  { print }' "$CFG" >"$CFG.new" && mv "$CFG.new" "$CFG"
cat >>"$CFG" <<'EOF'
decision_log: {path: decisions.jsonl}
policy:
  default: {mode: monitor}
  rules:
    - {name: native-idp, match: {idp: pq-idp}, mode: enforce}
    - {name: scim, match: {protocol: scim}, mode: enforce}
EOF
sed -n '/^policy:/,$p' "$CFG"
echo "The IdP that signs ML-DSA itself is enforced from day one; the legacy IdP starts in monitor."

# The app answers 401 without a token once it has fetched the IdP keys.
for _ in $(seq 100); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9100/)" = 401 ] && break; sleep 0.1
done

step "pquantproxy check (app proxy)"
"$B/pquantproxy" check -config "$CFG"

"$B/pquantproxy" run -config "$WORK/idp/pquantproxy.yaml"  >"$WORK/edge.log" 2>&1 &
"$B/pquantproxy" run -config "$WORK/scim/pquantproxy.yaml" >"$WORK/egress.log" 2>&1 &
"$B/pquantproxy" run -config "$CFG"                    2>"$WORK/guard.log" &
GUARD=$!
for port in 9901 9902 9903; do
  for _ in $(seq 50); do curl -sf "http://127.0.0.1:$port/readyz" >/dev/null && break; sleep 0.1; done
done

CA="$WORK/app/tls/cert.pem"
# pqclient, not curl: the guard only accepts post-quantum TLS (ML-KEM).
orders() { "$B/pqclient" -guard https://localhost:9443 -ca "$CA" -token-from "$1" || { logs; exit 1; }; }

step "Native ML-DSA token from the second IdP, straight to the app's proxy (no edge needed)"
orders http://127.0.0.1:9050

step "Classical token straight from the legacy IdP: let through, because that IdP is in monitor"
orders http://127.0.0.1:9000
echo "   The guard logged it as a monitor pass with reason \"missing\"."

step "Switch the legacy IdP to enforce"
if "$B/pquantproxy" enforce -config "$CFG" -idp idp -admin http://127.0.0.1:9902; then
  echo "enforce should have refused: one guard copy and a monitor pass were seen" >&2; exit 1
fi
echo "-> pquantproxy refused, for the reasons above. This demo goes ahead anyway with -force."
"$B/pquantproxy" enforce -config "$CFG" -idp idp -admin http://127.0.0.1:9902 -force
kill -HUP "$GUARD"
reloaded='pquantproxy_config_reloads_total{result="ok"} 1'
for _ in $(seq 50); do
  curl -s http://127.0.0.1:9902/metrics | grep -qF "$reloaded" && break; sleep 0.1
done
curl -s http://127.0.0.1:9902/metrics | grep -qF "$reloaded" && echo "reloaded without a restart: the legacy IdP is now enforced"

step "Client walk-through: tokens, SAML and SCIM, each followed by a forged copy"
"$B/pqclient" -edge https://localhost:8443 -guard https://localhost:9443 -egress http://127.0.0.1:8480 \
  -ca "$WORK/idp/tls/cert.pem,$CA" || { logs; exit 1; }

step "App proxy status and metrics"
curl -s http://127.0.0.1:9902/status; echo
curl -s http://127.0.0.1:9902/metrics | grep -E '^pquantproxy_(policy_mode|tls_handshakes_total|config_reloads_total|upstream_up)'

step "Evidence: pquantproxy report -format md"
"$B/pquantproxy" report -logs "$WORK/app/decisions.jsonl" -config "$CFG" -format md
