---
title: "Envoy Gateway"
weight: 30
---

Envoy Gateway configures Envoy from Gateway API resources. A
`SecurityPolicy` with `extAuth` attached to an `HTTPRoute` makes Envoy ask
the guard about each request on that route, over gRPC.

Tokens through Envoy Gateway are tested in CI every night. The kind
end-to-end test installs Envoy Gateway 1.10.0 with the Helm chart's
SecurityPolicy, then sends requests through a real Gateway: a countersigned
token gets 200 and an unsigned token gets 401. SAML and WS-Federation forms
(`bodyToExtAuth`) are documented, not tested with traffic yet. The snippet
below follows Envoy Gateway's `SecurityPolicy` v1alpha1 fields, and the
chart's SecurityPolicy is checked against the CRD schema.

If you install the guards with the Helm chart, read
[Envoy Gateway with the Helm chart](/docs/kubernetes/envoy-gateway/): the
chart renders the SecurityPolicy and the ReferenceGrant for you.

## 1. Generate the files

```sh
pquantproxy init guard -dir pq-guard -gateway envoy-gateway -trust pq-edge/trust-bundle -app-host api.example.com
```

The guard listens on `:9191` so Envoy pods can reach it:

```yaml
authz:
  grpc_listen: :9191
```

## 2. Run the guard

Run it in the namespace of your HTTPRoute: the Helm chart, or your own
Deployment and a Service named `pquantproxy` on port 9191. Run at least two
copies.

## 3. Attach the SecurityPolicy

Edit `targetRefs` to name your HTTPRoute, then apply:

```yaml
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: pquantproxy
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: my-route        # the HTTPRoute for api.example.com
  extAuth:
    failOpen: true          # set to false before you enforce
    bodyToExtAuth:          # needed to check SAML and WS-Federation forms
      maxRequestBytes: 65536
    grpc:
      backendRefs:
        - name: pquantproxy
          port: 9191
```

```sh
kubectl apply -f pq-guard/envoy-gateway-securitypolicy.yaml
```

If the guard Service is in another namespace, add `namespace:` to the
backend ref and a `ReferenceGrant` in the guard's namespace that lets
SecurityPolicies from the route's namespace reach the Service:

```yaml
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: pquantproxy-from-shop
  namespace: pquantproxy            # where the guard Service is
spec:
  from:
    - {group: gateway.envoyproxy.io, kind: SecurityPolicy, namespace: shop}
  to:
    - {group: "", kind: Service, name: pquantproxy}
```

## Failure mode

`extAuth.failOpen` is Envoy's `failure_mode_allow`. `pquantproxy init guard`
writes `true`, because a new guard only monitors and a guard outage should
not stop logins. Set it to `false` before any route or policy rule
enforces; left `true`, unsigned logins pass whenever the guards are down.
`pquantproxy enforce` reminds you when its change is the first that enforces. `pquantproxy check` says which one your config needs; the Helm
chart sets it from your rules.

## Forms

`bodyToExtAuth` sends the body, so the guard can check SAML and
WS-Federation forms. ext_authz cannot change the body, so the
`PQCountersig` field stays in the form your app receives. Without
`bodyToExtAuth`, forms pass with no decision.

## What can go wrong

- **Every request on the route is refused.** Envoy cannot reach the guard
  (wrong Service name or port, or a missing ReferenceGrant across
  namespaces) and `failOpen` is false. Fix: check `backendRefs` and the
  ReferenceGrant, then `kubectl get securitypolicy -A` for its status.
- **Requests pass but nothing shows in coverage.** The SecurityPolicy is
  attached to a different route. Fix: check `targetRefs` names the HTTPRoute
  that serves your app.
