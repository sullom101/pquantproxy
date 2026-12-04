#!/usr/bin/env bash
# Runs the whole demo on this machine:
#   a legacy identity provider and a legacy app (they only know RSA),
#   a proxy in front of each, and a proxy beside a SCIM provisioning client.
# Everything is set up with `pqproxy init`, exactly as you would for real.
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT
step() { printf '\n== %s\n' "$*"; }

go build -o "$WORK/bin/" ./cmd/...
B="$WORK/bin"

step "Legacy systems (unchanged)"
"$B/demo-idp" -listen 127.0.0.1:9000 -issuer https://localhost:8443 2>"$WORK/idp.log" &
"$B/demo-api" -listen 127.0.0.1:9100 -idp http://127.0.0.1:9000 2>"$WORK/api.log" &
echo "identity provider on 127.0.0.1:9000, app on 127.0.0.1:9100"

step "Set up the proxy in front of the identity provider"
"$B/pqproxy" init -dir "$WORK/idp" -idp http://127.0.0.1:9000 -listen 127.0.0.1:8443 -admin 127.0.0.1:9901

step "Set up the proxy in front of the app, trusting the identity provider's key"
"$B/pqproxy" init -dir "$WORK/app" -app http://127.0.0.1:9100 -trust "$WORK/idp/pub" \
  -listen 127.0.0.1:9443 -admin 127.0.0.1:9902

step "Set up the proxy beside the SCIM client (it calls the app's proxy)"
"$B/pqproxy" init -dir "$WORK/scim" -client https://localhost:9443 -client-ca "$WORK/app/tls/cert.pem" \
  -listen 127.0.0.1:8480 -admin 127.0.0.1:9903
# The app proxy must also trust the SCIM signer: hand it that public key.
"$B/pqkeygen" -keys "$WORK/scim/pub" -public "$WORK/app/keys"

# The app answers 401 without a token once it has fetched the IdP key.
for _ in $(seq 100); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9100/)" = 401 ] && break; sleep 0.1
done

step "pqproxy check (app proxy)"
"$B/pqproxy" check -config "$WORK/app/pqproxy.json"

"$B/pqproxy" -config "$WORK/idp/pqproxy.json"  2>"$WORK/edge.log" &
"$B/pqproxy" -config "$WORK/scim/pqproxy.json" 2>"$WORK/egress.log" &
"$B/pqproxy" -config "$WORK/app/pqproxy.json"  2>"$WORK/guard.log" &
GUARD=$!

for port in 9901 9902 9903; do
  for _ in $(seq 50); do curl -sf "http://127.0.0.1:$port/readyz" >/dev/null && break; sleep 0.1; done
done
step "Switch the app proxy from monitor to enforce, without a restart"
sed -i.bak 's/"mode": "monitor"/"mode": "enforce"/' "$WORK/app/pqproxy.json"
kill -HUP "$GUARD"
for _ in $(seq 50); do
  curl -s http://127.0.0.1:9902/debug/vars | grep -q '"pq_config_reloads": 1' && break; sleep 0.1
done
curl -s http://127.0.0.1:9902/debug/vars | grep -q '"pq_config_reloads": 1' && echo "reloaded: now enforcing"

step "Client walk-through"
"$B/pqclient" -edge https://localhost:8443 -guard https://localhost:9443 -egress http://127.0.0.1:8480 \
  -ca "$WORK/idp/tls/cert.pem,$WORK/app/tls/cert.pem" \
  || { echo "--- guard log"; cat "$WORK/guard.log"; echo "--- edge log"; cat "$WORK/edge.log"; echo "--- egress log"; cat "$WORK/egress.log"; exit 1; }

step "App proxy status and metrics"
curl -s http://127.0.0.1:9902/status; echo
curl -s http://127.0.0.1:9902/debug/vars | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps({k:v for k,v in d.items() if k.startswith("pq_")}, indent=2))'
