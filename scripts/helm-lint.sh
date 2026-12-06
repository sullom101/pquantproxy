#!/usr/bin/env bash
# Checks the Helm chart (PLAN Task 10.2):
#   - helm lint with every value set in charts/pquantproxy/ci/;
#   - helm template of each set (and the e2e values), validated by
#     kubeconform -strict against the vendored schemas for Kubernetes 1.29
#     and the Istio, Envoy Gateway, Gateway API and Prometheus Operator CRDs;
#   - the rendered pquantproxy configs load (charts/pquantproxy/test/configcheck);
#   - golden snapshots in charts/pquantproxy/test/golden (UPDATE_GOLDEN=1, or
#     make helm-golden, rewrites them);
#   - the chart README is what helm-docs generates.
set -euo pipefail
cd "$(dirname "$0")/.."
chart=charts/pquantproxy
bin=$(pwd)/bin
schemas=$chart/test/schemas
golden=$chart/test/golden
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for t in helm kubeconform helm-docs; do
  [[ -x "$bin/$t" ]] || { echo "helm-lint: $bin/$t is missing; run make tools" >&2; exit 1; }
done
go build -o "$tmp/configcheck" ./charts/pquantproxy/test/configcheck

render() { # name values-file
  "$bin/helm" template pquantproxy "$chart" -n pquantproxy -f "$2" \
    --kube-version 1.31.0 --api-versions monitoring.coreos.com/v1 > "$tmp/$1.yaml"
}

fail=0
sets=()
for f in "$chart"/ci/*-values.yaml; do sets+=("$(basename "$f" -values.yaml):$f"); done
sets+=("e2e:test/e2e/values.yaml")
mkdir -p "$golden"
for s in "${sets[@]}"; do
  name=${s%%:*}; file=${s#*:}
  echo "helm-lint: $name"
  "$bin/helm" lint --strict "$chart" -f "$file" --kube-version 1.31.0 >"$tmp/lint.txt" 2>&1 || { cat "$tmp/lint.txt"; fail=1; }
  render "$name" "$file"
  "$bin/kubeconform" -strict -summary -kubernetes-version 1.29.0 \
    -schema-location "$schemas/k8s/{{.ResourceKind}}{{.KindSuffix}}.json" \
    -schema-location "$schemas/crd/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json" \
    "$tmp/$name.yaml" || fail=1
  # Every pquantproxy config the chart rendered must load.
  "$tmp/configcheck" "$tmp/$name.yaml" || fail=1
  if [[ "${UPDATE_GOLDEN:-}" == "1" ]]; then
    cp "$tmp/$name.yaml" "$golden/$name.yaml"
  elif ! diff -u "$golden/$name.yaml" "$tmp/$name.yaml" >"$tmp/diff.txt"; then
    echo "  the rendered chart differs from $golden/$name.yaml (run make helm-golden if the change is intended):"
    head -40 "$tmp/diff.txt"; fail=1
  fi
done

# Behaviour the chart promises (PLAN Task 10.1 rules).
eg=$chart/ci/envoy-gateway-values.yaml
t() { "$bin/helm" template pquantproxy "$chart" -n pquantproxy -f "$eg" --kube-version 1.31.0 "$@"; }
check() { # description command...
  if ! "${@:2}" >/dev/null 2>&1; then echo "helm-lint: $1"; fail=1; fi
}
check "failureModeAllow auto must be true while nothing enforces" grep -q "failOpen: true" <(t)
check "failureModeAllow auto must be false once a rule enforces" grep -q "failOpen: false" <(t --set policy.default.mode=enforce)
check "failureModeAllow false must win over auto" grep -q "failOpen: false" <(t --set failureModeAllow=false)
sum() { grep -m1 "checksum/config-shape" | awk '{print $2}'; }
a=$(t | sum); b=$(t --set policy.default.mode=enforce | sum); c=$(t --set guard.front=inline --set guard.tlsSecretName=x --set 'guard.upstreams[0]=http://app' | sum)
check "a mode change must not restart the guards (config-shape checksum changed)" test "$a" = "$b"
check "a shape change must restart the guards (config-shape checksum did not change)" test "$a" != "$c"
eg2=$chart/ci/edge-guard-values.yaml
check "NOTES and the edge config must warn when enforcing with local keys" grep -q "WARNING: a rule enforces" <("$bin/helm" template pquantproxy "$chart" --kube-version 1.31.0 -f "$eg2")
no_warning() { out=$("$bin/helm" template pquantproxy "$chart" --kube-version 1.31.0 -f "$eg2" --set policy.rules=null) && ! grep -q WARNING <<<"$out"; }
check "no local-key warning in monitor mode" no_warning
typo_refused() { out=$("$bin/helm" template x "$chart" --kube-version 1.31.0 --set guard.replica=3 2>&1); grep -q "additional properties 'replica'" <<<"$out"; }
check "a values typo must be refused by values.schema.json" typo_refused
no_sleep_old() { out=$("$bin/helm" template x "$chart" -f "$eg" --kube-version 1.29.0) && ! grep -q 'sleep:' <<<"$out"; }
check "preStop sleep must be left out before Kubernetes 1.30" no_sleep_old
check "preStop sleep must be set from Kubernetes 1.30" grep -q "sleep: {seconds: 5}" <(t)
check "the memory limit must reach pquantproxy" grep -q PQUANTPROXY_MEMORY_LIMIT_MIB <(t)
check "--set-file config= must replace the rendered guard config" grep -q "custom-config-marker" <(t --set-string config="version: 2 # custom-config-marker")
eg_forms() { # only the forms: true policy sends bodies to the guard
  out=$(t) && [ "$(grep -c 'bodyToExtAuth:' <<<"$out")" = 1 ] &&
    grep -A20 'name: pquantproxy-storefront-sso' <<<"$out" | grep -q 'maxRequestBytes: 65536'
}
check "Envoy Gateway: forms: true must send bodies to the guard, and only for that policy" eg_forms
is=charts/pquantproxy/ci/istio-values.yaml
istio_forms() {
  out=$("$bin/helm" template pquantproxy "$chart" -n pquantproxy -f "$is" --kube-version 1.31.0) &&
    prov=$(grep -A1 '^  provider:' <<<"$out") &&
    [ "$(grep -c 'name: pquantproxy-forms$' <<<"$prov")" = 1 ] && [ "$(grep -c 'name: pquantproxy$' <<<"$prov")" = 2 ]
}
check "Istio: forms: true policies must use the -forms provider, others the plain one" istio_forms
mix=charts/pquantproxy/ci/istio-envoy-gateway-values.yaml
mixed() { # which policies each gateway gets when both are on
  out=$("$bin/helm" template pquantproxy "$chart" -n pquantproxy -f "$mix" --kube-version 1.31.0) &&
    ap=$(grep -A3 '^kind: AuthorizationPolicy' <<<"$out" | grep -o 'name: pquantproxy-[a-z-]*' | sort | tr '\n' ' ') &&
    sp=$(grep -A3 '^kind: SecurityPolicy' <<<"$out" | grep -o 'name: pquantproxy-[a-z-]*' | sort | tr '\n' ' ') &&
    [ "$ap" = "name: pquantproxy-checkout name: pquantproxy-orders " ] && [ "$sp" = "name: pquantproxy-checkout name: pquantproxy-storefront " ]
}
check "Istio and Envoy Gateway together: each policy must go to the gateway its fields name" mixed
eg_needs_refs() { out=$("$bin/helm" template x "$chart" --kube-version 1.31.0 -f "$mix" --set istio.enabled=false 2>&1); grep -q "policies\[orders\].targetRefs is required" <<<"$out"; }
check "Envoy Gateway alone must still require targetRefs on every policy" eg_needs_refs
sc=charts/pquantproxy/ci/guard-sidecar-values.yaml
sidecar_follows_mode() { # helm upgrade to enforce must reach the sidecar config too
  out=$("$bin/helm" template pquantproxy "$chart" -n pquantproxy -f "$sc" --kube-version 1.31.0 --set policy.default.mode=enforce) &&
    awk '/name: pquantproxy-sidecar/{f=1} f&&/policy:/{print; exit}' <<<"$out" | grep -q '"mode":"enforce"'
}
check "the guard sidecar config must follow policy changes" sidecar_follows_mode
sidecar_needs_tls() { out=$("$bin/helm" template x "$chart" --kube-version 1.31.0 -f "$sc" --set sidecar.tlsSecretName= 2>&1); grep -q "sidecar.tlsSecretName is required" <<<"$out"; }
check "the guard sidecar must refuse to render without TLS" sidecar_needs_tls
sidecar_notes() { # helm template skips NOTES.txt: render it through tpl in a copy of the chart
  rm -rf "$tmp/notes-chart" && cp -R "$chart" "$tmp/notes-chart" && cp "$chart/templates/NOTES.txt" "$tmp/notes-chart/notes-copy.txt" &&
    printf '%s\n' 'apiVersion: v1' 'kind: ConfigMap' 'metadata: {name: notes}' 'data:' '  notes: |' '{{ tpl (.Files.Get "notes-copy.txt") . | indent 4 }}' > "$tmp/notes-chart/templates/notes-copy.yaml" &&
    grep -q "containerPort: 8443" <("$bin/helm" template pquantproxy "$tmp/notes-chart" -n pquantproxy --kube-version 1.31.0 -f "$sc" --show-only templates/notes-copy.yaml)
}
check "NOTES must print the guard sidecar container" sidecar_notes
es=charts/pquantproxy/ci/edge-sidecar-values.yaml
edge_sidecar_config() { # the IdP's own pod: listen on the pod port, forward to 127.0.0.1, admin on loopback
  out=$("$bin/helm" template pquantproxy "$chart" -n pquantproxy -f "$es" --kube-version 1.31.0 --show-only templates/edge-sidecar-configmap.yaml) &&
    grep -q "namespace: idp" <<<"$out" && grep -q "listen: 0.0.0.0:8443" <<<"$out" && grep -q "admin: 127.0.0.1:9902" <<<"$out" &&
    grep -q 'upstreams: \["http://127.0.0.1:8080"\]' <<<"$out" && grep -q 'idp: "corp"' <<<"$out" && grep -q 'match: {host: "login.example.com"}' <<<"$out"
}
check "the edge sidecar config must listen in the pod and forward to the IdP on 127.0.0.1" edge_sidecar_config
edge_sidecar_needs_tls() { out=$("$bin/helm" template x "$chart" --kube-version 1.31.0 -f "$es" --set edgeSidecar.tlsSecretName= 2>&1); grep -q "edgeSidecar.tlsSecretName is required" <<<"$out"; }
check "the edge sidecar must refuse to render without TLS" edge_sidecar_needs_tls
edge_sidecar_needs_idp() { out=$("$bin/helm" template x "$chart" --kube-version 1.31.0 -f "$es" --set edgeSidecar.idpName= 2>&1); grep -q "edgeSidecar.idpName is required" <<<"$out"; }
check "the edge sidecar must refuse to render without an IdP name" edge_sidecar_needs_idp
edge_sidecar_notes() {
  out=$("$bin/helm" template pquantproxy "$tmp/notes-chart" -n pquantproxy --kube-version 1.31.0 -f "$es" --show-only templates/notes-copy.yaml) &&
    grep -q "name: pquantproxy-edge$" <<<"$out" && grep -q "name: pq-copy-keys" <<<"$out" && grep -q "name: pq-copy-root" <<<"$out" &&
    grep -q "containerPort: 8443" <<<"$out" && grep -q "secretName: pquantproxy-edge-keys" <<<"$out"
}
check "NOTES must print the edge sidecar containers" edge_sidecar_notes
alert_guards_only() { grep -q 'up{job="pquantproxy-guard", namespace="pquantproxy"}' <(t --set monitoring.prometheusRule=true --api-versions monitoring.coreos.com/v1); }
check "the guards-down alert must count guards only" alert_guards_only

cp -R "$chart" "$tmp/chart-docs"
"$bin/helm-docs" --chart-search-root "$tmp/chart-docs" >/dev/null 2>&1
if ! diff -q "$chart/README.md" "$tmp/chart-docs/README.md" >/dev/null; then
  if [[ "${UPDATE_GOLDEN:-}" == "1" ]]; then cp "$tmp/chart-docs/README.md" "$chart/README.md"
  else echo "helm-lint: charts/pquantproxy/README.md is out of date; run make helm-golden"; fail=1; fi
fi
exit $fail
