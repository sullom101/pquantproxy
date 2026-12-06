---
title: "Envoy Gateway with the Helm chart"
weight: 20
---

With Envoy Gateway, a `SecurityPolicy` attached to an `HTTPRoute` makes
Envoy ask the pquantproxy guards about each request on that route, over gRPC
(`extAuth`). With `envoyGateway.enabled: true`, the chart renders one
SecurityPolicy per entry in `policies`, plus a `ReferenceGrant` so policies
in other namespaces may reach the guard Service.

This setup is documented, not tested with traffic in CI. The rendered
objects are checked against the Envoy Gateway and Gateway API CRD schemas,
and the optional end-to-end step (`E2E_ENVOY_GATEWAY=1`) checks that the
chart's SecurityPolicy is created in a real cluster.

## Values

```yaml
idps:
  - name: corp
    issuers: ["https://login.example.com"]
    countersigned_by: {keys_dir: /etc/pquantproxy/trust/corp}
trust: {secretName: pquantproxy-trust}
envoyGateway: {enabled: true}
policies:
  - name: storefront
    namespace: shop
    targetRefs:
      - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: storefront}
```

`targetRefs` is required for each entry; `helm install` stops with an
error if it is missing. `namespace` is where the HTTPRoute lives (default:
the release namespace).

### With Istio in the same release

You can turn on `istio.enabled` too, for apps inside the mesh. Then each
entry goes to the gateway its fields name:

| Entry has | Gets |
| --- | --- |
| `targetRefs` only | An Envoy Gateway SecurityPolicy |
| `selector` only (or neither) | An Istio AuthorizationPolicy |
| Both | Both |

Don't give one route both, unless you want every request checked twice:
the second check sees the token after the first guard removed its
countersignature, so it fails once you enforce.

```sh
helm install pquantproxy ./charts/pquantproxy -n pquantproxy --create-namespace -f my-values.yaml
```

## What the chart renders

A SecurityPolicy in the route's namespace:

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: pquantproxy-storefront
  namespace: shop
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: storefront}
  extAuth:
    failOpen: true          # from failureModeAllow: false once any rule enforces
    grpc:
      backendRefs:
        - name: pquantproxy-guard
          namespace: pquantproxy
          port: 9191
```

And, because `shop` is not the release namespace, a ReferenceGrant in the
release namespace:

```yaml
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: pquantproxy-from-shop
  namespace: pquantproxy
spec:
  from:
    - {group: gateway.envoyproxy.io, kind: SecurityPolicy, namespace: shop}
  to:
    - {group: "", kind: Service, name: pquantproxy-guard}
```

One ReferenceGrant is rendered per namespace that holds a SecurityPolicy,
except the release namespace itself.

## Failure mode

Unlike Istio, the failure mode lives in the SecurityPolicy, so the chart
sets it for you. With `failureModeAllow: auto` (default), `failOpen` is
`true` only while no rule enforces. When you switch to enforce with
`helm upgrade`, the SecurityPolicies change to `failOpen: false` in the
same upgrade:

```sh
helm upgrade pquantproxy ./charts/pquantproxy -n pquantproxy --reuse-values --set policy.default.mode=enforce
```

## SAML and WS-Federation forms

By default the SecurityPolicy doesn't send the request body, so the guard
never sees login forms and lets them through. Add a policy for your login
(ACS) route with `forms: true`; the chart then sets `bodyToExtAuth` on that
SecurityPolicy only:

```yaml
policies:
  - name: storefront
    namespace: shop
    targetRefs:
      - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: storefront}
  - name: storefront-sso
    namespace: shop
    forms: true
    targetRefs:
      - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: storefront-sso}
```

Envoy then buffers request bodies up to 64 KiB on that route and answers
413 to larger ones, which is why `forms: true` belongs on the login route,
not on API routes that take uploads. ext_authz can't change the body, so the
`PQCountersig` field stays in the form your app receives; apps ignore
unknown form fields. This is rendered and validated by `make helm-lint`;
traffic through Envoy Gateway is documented, not tested in CI.

## NetworkPolicy

If you turn on `networkPolicy.enabled`, list the namespace where Envoy
Gateway runs its Envoy pods in `networkPolicy.gatewayNamespaceLabels`
(the default lists only `istio-system`):

```yaml
networkPolicy:
  enabled: true
  gatewayNamespaceLabels:
    - {kubernetes.io/metadata.name: envoy-gateway-system}
```

## What can go wrong

- **`helm install` fails with "policies[...].targetRefs is required".**
  Fix: add `targetRefs` naming the HTTPRoute to each `policies` entry. If
  that entry is for Istio, turn on `istio.enabled` as well.
- **Every request on the route is refused.** Envoy cannot reach the guards
  and `failOpen` is false. Fix: check the ReferenceGrant exists in the
  release namespace, and that a NetworkPolicy does not block the Envoy pods.
- **The SecurityPolicy shows as not accepted.** Fix:
  `kubectl -n shop describe securitypolicy pquantproxy-storefront` and read its
  status conditions.
