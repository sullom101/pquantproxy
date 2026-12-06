#!/usr/bin/env bash
# Kubernetes end-to-end test (PLAN Task 9.3): kind + Istio + the Helm chart.
# Needs Docker and about 6 GB of free memory. Always deletes the cluster,
# unless E2E_KEEP=1.
#
#   make e2e
#   E2E_KEEP=1 make e2e     # leave the cluster up to look around
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(pwd)
run=test/e2e/.run
cluster=pquantproxy-e2e
ctx=kind-$cluster

# Pinned versions. The node image is the default of kind v0.33.0
# (tools/versions.env); kind's release notes require the digest.
NODE_IMAGE=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
ISTIO_VERSION=1.29.7
KUBECTL_VERSION=v1.37.0

if ! docker info >/dev/null 2>&1; then
  echo "e2e: Docker is not running. Start Docker and try again." >&2
  exit 1
fi
make tools >/dev/null
os=$(go env GOOS); arch=$(go env GOARCH)
mkdir -p "$run/bin"

# fetch URL OUT: download a release file and check it against the
# checksum file published next to it.
fetch() {
  curl -fsSL "$1" -o "$2"
  want=$(curl -fsSL "$1.sha256" | awk '{print $1}')
  got=$(shasum -a 256 "$2" | awk '{print $1}')
  if [ "$want" != "$got" ]; then
    echo "e2e: checksum mismatch for $1" >&2
    rm -f "$2"
    exit 1
  fi
}

if [ ! -x "$run/bin/kubectl" ]; then
  echo "e2e: downloading kubectl $KUBECTL_VERSION"
  fetch "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/$os/$arch/kubectl" "$run/bin/kubectl"
  chmod +x "$run/bin/kubectl"
fi
if [ ! -x "$run/bin/istioctl" ]; then
  echo "e2e: downloading istioctl $ISTIO_VERSION"
  iarch=$arch
  [ "$os" = darwin ] && ios=osx || ios=$os
  [ "$os" = darwin ] && [ "$arch" = arm64 ] && iarch=arm64
  file=istioctl-$ISTIO_VERSION-$ios-$iarch.tar.gz
  [ "$os" = darwin ] && [ "$arch" = amd64 ] && file=istioctl-$ISTIO_VERSION-osx.tar.gz
  fetch "https://github.com/istio/istio/releases/download/$ISTIO_VERSION/$file" "$run/istioctl.tgz"
  tar -xzf "$run/istioctl.tgz" -C "$run/bin" istioctl
  rm -f "$run/istioctl.tgz"
fi
export PATH="$root/$run/bin:$root/bin:$PATH"

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    kubectl --context "$ctx" get pods -A 2>/dev/null || true
    kubectl --context "$ctx" -n pquantproxy logs -l app.kubernetes.io/name=pquantproxy --tail 40 --prefix 2>/dev/null || true
    if [ -n "${KEEP_LOGS:-}" ]; then
      kind export logs "$KEEP_LOGS" --name "$cluster" >/dev/null 2>&1 || true
      echo "e2e: cluster logs saved in $KEEP_LOGS" >&2
    fi
  fi
  if [ "${E2E_KEEP:-}" = "1" ]; then
    echo "e2e: E2E_KEEP=1, leaving the cluster. Delete it with: kind delete cluster --name $cluster" >&2
  else
    kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
  fi
  exit "$status"
}
trap cleanup EXIT INT TERM

echo "e2e: building images"
docker build -q --load -t pquantproxy:dev . >/dev/null
docker build -q --load -f Dockerfile.test -t pquantproxy-test:dev . >/dev/null

echo "e2e: creating the kind cluster"
kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
kind create cluster --name "$cluster" --image "$NODE_IMAGE" --wait 120s
kind load docker-image --name "$cluster" pquantproxy:dev pquantproxy-test:dev

echo "e2e: installing Istio $ISTIO_VERSION with pquantproxy as an ext_authz provider"
cat > "$run/istio.yaml" <<'YAML'
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
spec:
  profile: minimal
  meshConfig:
    extensionProviders:
      - name: pquantproxy
        envoyExtAuthzGrpc:
          service: pquantproxy-guard.pquantproxy.svc.cluster.local
          port: 9191
          timeout: 200ms
YAML
istioctl --context "$ctx" install -y -f "$run/istio.yaml"

echo "e2e: making keys, root and certificate"
go build -o "$run/bin/" ./cmd/pquantproxy
rm -rf "$run/files" && mkdir -p "$run/files"
pquantproxy keys generate -dir "$run/files/keys" -tls "$run/files/tls" \
  -hosts pquantproxy-edge.pquantproxy.svc.cluster.local,pquantproxy-edge.pquantproxy.svc,pquantproxy-edge,echo-sc.e2e-sc.svc.cluster.local,idp-es.e2e-es.svc.cluster.local >/dev/null
pquantproxy root init -dir "$run/files/root" -alg SLH-DSA-SHAKE-128s >/dev/null

k() { kubectl --context "$ctx" "$@"; }
k create namespace pquantproxy
k create namespace e2e-sc   # the guard sidecar app (outside the mesh)
k create namespace e2e-es   # the IdP with the edge sidecar (outside the mesh)
k apply -f test/e2e/apps.yaml
for ns in pquantproxy e2e e2e-sc; do
  k -n "$ns" create secret generic pquantproxy-e2e-trust \
    --from-file=root.jwk="$run/files/root/root.jwk" --from-file=ca.pem="$run/files/tls/cert.pem"
done
for ns in pquantproxy e2e-sc e2e-es; do
  k -n "$ns" create secret tls pquantproxy-e2e-tls --cert "$run/files/tls/cert.pem" --key "$run/files/tls/key.pem"
done
for ns in pquantproxy e2e-es; do
  k -n "$ns" create secret generic pquantproxy-e2e-keys --from-file="$run/files/keys"
  k -n "$ns" create secret generic pquantproxy-e2e-root --from-file="$run/files/root"
done
k -n e2e rollout status deploy --timeout 180s

echo "e2e: installing the chart"
helm --kube-context "$ctx" -n pquantproxy install pquantproxy charts/pquantproxy -f test/e2e/values.yaml --wait --timeout 5m
# An app with the guard as a sidecar, using the config the chart rendered in e2e-sc.
k apply -f test/e2e/sidecar.yaml
k -n e2e-sc rollout status deploy --timeout 180s
# An IdP with the edge as a sidecar, using the config the chart rendered in e2e-es.
k apply -f test/e2e/edge-sidecar.yaml
k -n e2e-es rollout status deploy --timeout 180s
if [ "${E2E_ENVOY_GATEWAY:-}" = "1" ]; then
  : "${E2E_ENVOY_GATEWAY_VERSION:?set E2E_ENVOY_GATEWAY_VERSION to the exact Envoy Gateway chart version to install}"
  helm --kube-context "$ctx" install eg oci://docker.io/envoyproxy/gateway-helm --version "$E2E_ENVOY_GATEWAY_VERSION" \
    -n envoy-gateway-system --create-namespace --wait
  k apply -f test/e2e/envoy-gateway.yaml
  k -n e2e-eg rollout status deploy --timeout 180s
  helm --kube-context "$ctx" -n pquantproxy upgrade pquantproxy charts/pquantproxy --reuse-values -f test/e2e/values-envoy-gateway.yaml --wait
fi

echo "e2e: running the tests"
E2E_ROOT="$root" E2E_KUBE_CONTEXT="$ctx" E2E_HELM="$root/bin/helm" \
  go test -tags e2e -count=1 -timeout 15m -v ./test/e2e/
