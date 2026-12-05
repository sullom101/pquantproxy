# Vendored JSON schemas for kubeconform

`scripts/helm-lint.sh` validates the rendered chart offline against these
files. They are copied unchanged from two repositories, at fixed commits.

| Folder | Source | Commit |
| --- | --- | --- |
| `k8s/` | https://github.com/yannh/kubernetes-json-schema, folder `v1.29.0-standalone-strict` (the chart's lowest supported Kubernetes version) | e62c03bd5a52fd34ff6ac28d083e2a300e0ae7c1 |
| `crd/` | https://github.com/datreeio/CRDs-catalog (Istio AuthorizationPolicy v1, Envoy Gateway SecurityPolicy v1alpha1, Gateway API ReferenceGrant v1beta1, Prometheus Operator ServiceMonitor and PrometheusRule v1) | a156431e79b70bc42c4a280a90abc1d5f1045e69 |

To add a kind, download its file from the same commit into the same layout:
`k8s/<kind>-<group>-<version>.json` or `crd/<group>/<kind>_<version>.json`.
