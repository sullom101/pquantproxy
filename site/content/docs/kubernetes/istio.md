---
title: "Istio with the Helm chart"
weight: 10
---

With Istio, the app's sidecar asks the pquantproxy guards about each request
over gRPC (`ext_authz`). Two pieces wire it up:

1. An **extension provider** named `pquantproxy` in Istio's mesh config. This is
   cluster-wide, so the chart cannot set it; you add it once.
2. An **AuthorizationPolicy** with `action: CUSTOM` for each app. The chart
   renders one per entry in `policies` when `istio.enabled` is true.

This is the setup the nightly end-to-end test runs: kind, Istio 1.29
(minimal profile), 3 guards and 2 edges from the chart, a token check
through the app's sidecar, a guard pod deleted under load with no failed
requests, and a `helm upgrade` from monitor to enforce.

```mermaid
flowchart LR
  C[Client pod] --> S[App sidecar]
  S -- "ext_authz gRPC :9191" --> G[pquantproxy-guard]
  G -- "allow / deny" --> S
  S --> A[App]
```

## 1. Values

```yaml
idps:
  - name: corp
    issuers: ["https://login.example.com"]
    countersigned_by:
      keyset_url: https://edge.example.com/.well-known/pquantproxy/keyset
      roots: [/etc/pquantproxy/trust/root.jwk]
trust: {secretName: pquantproxy-trust}
policy:
  default: {mode: monitor}
istio:
  enabled: true
  provider: pquantproxy        # the extension provider name in meshConfig
policies:
  - name: orders
    namespace: shop
    selector: {app: orders}
    notPaths: [/healthz]
  - name: billing
    namespace: billing
    selector: {app: billing}
    paths: ["/api/*"]
```

Each `policies` entry takes:

| Field | What it does |
| --- | --- |
| `name` | The policy is named `pquantproxy-<name>` |
| `namespace` | The app's namespace (default: the release namespace) |
| `selector` | The app's pod labels. Leave it out to cover every pod in the namespace |
| `paths` | Only these paths are sent to the guards |
| `notPaths` | These paths are not sent to the guards (health checks, for example) |

```sh
helm install pquantproxy ./charts/pquantproxy -n pquantproxy --create-namespace -f my-values.yaml
```

## 2. The extension provider

After install, the notes print the entry to add, with the guard Service
name and the right `failOpen` value for your rules:

```yaml
meshConfig:
  extensionProviders:
    - name: pquantproxy
      envoyExtAuthzGrpc:
        service: pquantproxy-guard.pquantproxy.svc.cluster.local
        port: 9191
        timeout: 200ms
        failOpen: true      # the notes print false once any rule enforces
```

Without the request body the guard never sees SAML and WS-Federation login
forms and lets them through. To check them, give the policy for your login
(ACS) path `forms: true`:

```yaml
policies:
  - name: orders-sso
    namespace: shop
    selector: {app: orders}
    paths: [/saml/acs]
    forms: true
```

That AuthorizationPolicy then uses a second provider, `pquantproxy-forms`, and
the install notes print its entry for `meshConfig.extensionProviders`. It
adds:

```yaml
      includeRequestBodyInCheck:
        maxRequestBytes: 65536
        packAsBytes: true
```

Bodies over 64 KiB on those paths get 413, so keep `forms: true` to login
paths. Form checks through Istio are documented, not tested in CI.

Apply it with `istioctl install -f`, IstioOperator `spec.meshConfig`, or the
`istio` ConfigMap. The end-to-end test uses:

```yaml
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
```

## 3. What the chart renders

For the `orders` entry above:

```yaml
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: pquantproxy-orders
  namespace: shop
spec:
  selector:
    matchLabels:
      app: orders
  action: CUSTOM
  provider:
    name: pquantproxy
  rules:
    - to:
        - operation:
            notPaths: ["/healthz"]
```

With neither `paths` nor `notPaths`, the rule is `- {}`: every request to
the selected pods goes to the guards.

## Switching to enforce

```sh
helm upgrade pquantproxy ./charts/pquantproxy -n pquantproxy --reuse-values --set policy.default.mode=enforce
```

The guards reload the ConfigMap without a restart. Then update the mesh
config: `failOpen` must be `false` once anything enforces. `helm upgrade`
prints the new value in the notes; apply it, because the chart cannot
change Istio's mesh config for you.

## Testing

Requests must pass through the app's sidecar to be checked. A
`kubectl port-forward` to the app skips the sidecar, so test from a pod
inside the mesh. The guards' admin port is fine to port-forward:

```sh
kubectl -n pquantproxy port-forward svc/pquantproxy-guard 9090:9090
pquantproxy coverage -admin http://127.0.0.1:9090
```

## What can go wrong

- **No policy is rendered.** `istio.enabled` is false or `policies` is
  empty. Fix: set both, then `helm template` to see the output.
- **Every check is blocked after turning on the NetworkPolicy.** Sidecars
  call the guards from the app's namespace, not from `istio-system`. Fix:
  add each app namespace to `networkPolicy.gatewayNamespaceLabels`.
- **Requests pass while every guard is down, in enforce mode.** The mesh
  config still has `failOpen: true`. Fix: set `failOpen: false` as the
  notes say.
- **Istio cannot find the provider.** The name in meshConfig differs from
  `istio.provider`. Fix: use the same name in both.
